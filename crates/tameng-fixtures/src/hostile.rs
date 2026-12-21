//! Input that Git cannot store: links, FIFOs, deep and wide trees, strange
//! names (design §6). Unix only, like the behaviour they test.
//!
//! Every function returns a [`Scene`] or fails; nothing is skipped silently.
//! What Tameng must do with a scene is asserted in the crate under test.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;

use crate::error::io_error;
use crate::{Canary, CanaryKind, FixtureError, TempDir};

/// A project to scan, and a directory beside it that must stay untouched.
#[derive(Debug)]
pub struct Scene {
    dir: TempDir,
    /// Fake secrets planted anywhere in the scene.
    pub canaries: Vec<Canary>,
}

impl Scene {
    /// Creates `project/` with a `pom.xml`, and `outside/` with a canary file.
    fn new() -> Result<Self, FixtureError> {
        let scene = Self::empty()?;
        write(&scene.project().join("pom.xml"), "<project/>\n")?;
        Ok(scene)
    }

    /// The same, without `pom.xml`.
    fn empty() -> Result<Self, FixtureError> {
        let canary = Canary::new(CanaryKind::Password, 900);
        let scene = Self {
            dir: TempDir::new()?,
            canaries: vec![canary.clone()],
        };
        mkdir(&scene.project())?;
        mkdir(&scene.outside())?;
        write(&scene.outside().join("private.txt"), &canary.value())?;
        write(&scene.outside().join("pom.xml"), "<project/>\n")?;
        Ok(scene)
    }

    /// The project directory to scan.
    pub fn project(&self) -> PathBuf {
        self.dir.path().join("project")
    }

    /// Files the scanner must never list or read.
    pub fn outside(&self) -> PathBuf {
        self.dir.path().join("outside")
    }
}

/// Links in every direction: to a file and a directory outside, to a directory
/// inside, and two links that point at each other. Five links in total.
pub fn links() -> Result<Scene, FixtureError> {
    let scene = Scene::new()?;
    let p = scene.project();
    mkdir(&p.join("real"))?;
    link(&scene.outside().join("private.txt"), &p.join("file-out"))?;
    link(&scene.outside(), &p.join("dir-out"))?;
    link(&p.join("real"), &p.join("dir-in"))?;
    link(&p.join("loop-b"), &p.join("loop-a"))?;
    link(&p.join("loop-a"), &p.join("loop-b"))?;
    Ok(scene)
}

/// A project directory that can be swapped for a link to the outside, as an
/// attacker would between a check and its use (G-2).
#[derive(Debug)]
pub struct SwapScene {
    /// The scene. `project/victim` is the directory that is swapped.
    pub scene: Scene,
}

/// Swaps the directory back and forth until it is dropped.
#[derive(Debug)]
pub struct Swapper {
    stop: Arc<AtomicBool>,
    swaps: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

/// A project whose `victim` directory can be swapped.
pub fn swapped_directory() -> Result<SwapScene, FixtureError> {
    let scene = Scene::new()?;
    mkdir(&scene.project().join("victim"))?;
    write(&scene.project().join("victim/inside.txt"), "inside\n")?;
    Ok(SwapScene { scene })
}

impl SwapScene {
    /// The directory that is swapped.
    pub fn victim(&self) -> PathBuf {
        self.scene.project().join("victim")
    }

    fn parked(&self) -> PathBuf {
        self.scene.dir.path().join("parked")
    }

    /// Replaces the directory with a link to `outside/`.
    pub fn swap_in(&self) -> Result<(), FixtureError> {
        swap_in(&self.victim(), &self.parked(), &self.scene.outside())
    }

    /// Puts the directory back.
    pub fn swap_out(&self) -> Result<(), FixtureError> {
        swap_out(&self.victim(), &self.parked())
    }

    /// Swaps back and forth in another thread until the result is dropped.
    /// Drop it before the scene.
    pub fn swap_repeatedly(&self) -> Swapper {
        let (victim, parked, outside) = (self.victim(), self.parked(), self.scene.outside());
        let stop = Arc::new(AtomicBool::new(false));
        let swaps = Arc::new(AtomicU64::new(0));
        let (stopped, counter) = (Arc::clone(&stop), Arc::clone(&swaps));
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                if swap_in(&victim, &parked, &outside).is_err()
                    || swap_out(&victim, &parked).is_err()
                {
                    break; // the count stops rising, which the test notices
                }
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        Swapper {
            stop,
            swaps,
            thread: Some(thread),
        }
    }
}

impl Swapper {
    /// Completed swaps. A test must check that this rises, otherwise it raced
    /// against nothing.
    pub fn swaps(&self) -> u64 {
        self.swaps.load(Ordering::Relaxed)
    }
}

impl Drop for Swapper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn swap_in(victim: &Path, parked: &Path, outside: &Path) -> Result<(), FixtureError> {
    fs::rename(victim, parked).map_err(io_error("moving", victim))?;
    link(outside, victim)
}

fn swap_out(victim: &Path, parked: &Path) -> Result<(), FixtureError> {
    fs::remove_file(victim).map_err(io_error("removing", victim))?;
    fs::rename(parked, victim).map_err(io_error("moving", parked))
}

/// A scene with a user configuration directory beside the project (G-3).
#[derive(Debug)]
pub struct ConfigScene {
    /// The scene.
    pub scene: Scene,
    /// The configuration file, as the user zone sees it.
    pub config: PathBuf,
}

fn config_scene() -> Result<ConfigScene, FixtureError> {
    let scene = Scene::new()?;
    let dir = scene.dir.path().join("config/tameng");
    mkdir(&dir)?;
    let config = dir.join("config.toml");
    Ok(ConfigScene { scene, config })
}

/// The configuration is a link to a valid file inside the project.
pub fn config_linked_into_project() -> Result<ConfigScene, FixtureError> {
    let made = config_scene()?;
    let inside = made.scene.project().join("tameng.toml");
    write(&inside, "[database]\nstale_after_days = 300\n")?;
    link(&inside, &made.config)?;
    Ok(made)
}

/// The configuration is a FIFO: opening it normally waits forever.
pub fn config_is_fifo() -> Result<ConfigScene, FixtureError> {
    let made = config_scene()?;
    fifo(&made.config)?;
    Ok(made)
}

/// The configuration has a fake secret where a setting name belongs (G-5).
pub fn config_with_secret_key() -> Result<ConfigScene, FixtureError> {
    let mut made = config_scene()?;
    let canary = Canary::new(CanaryKind::AwsAccessKey, 901);
    write(&made.config, &format!("{} = 1\n", canary.value()))?;
    made.scene.canaries.push(canary);
    Ok(made)
}

/// `count` empty directories next to each other (G-4).
pub fn many_directories(count: u32) -> Result<Scene, FixtureError> {
    let scene = Scene::empty()?;
    for i in 0..count {
        mkdir(&scene.project().join(format!("d{i}")))?;
    }
    Ok(scene)
}

/// Directories nested `depth` deep, with a `pom.xml` at the bottom.
pub fn deep_tree(depth: u32) -> Result<Scene, FixtureError> {
    let scene = Scene::empty()?;
    let mut dir = scene.project();
    for _ in 0..depth {
        dir.push("d");
    }
    mkdir(&dir)?;
    write(&dir.join("pom.xml"), "<project/>\n")?;
    Ok(scene)
}

/// `count` ordinary files whose names sort before `pom.xml` (G-6).
pub fn manifest_after_files(count: u32) -> Result<Scene, FixtureError> {
    let scene = Scene::new()?;
    for i in 0..count {
        write(&scene.project().join(format!("a{i:06}.txt")), "")?;
    }
    Ok(scene)
}

/// A FIFO and a socket, both named `pom.xml`.
pub fn special_manifests() -> Result<Scene, FixtureError> {
    let scene = Scene::empty()?;
    for name in ["fifo", "socket"] {
        mkdir(&scene.project().join(name))?;
    }
    fifo(&scene.project().join("fifo/pom.xml"))?;
    let path = scene.project().join("socket/pom.xml");
    // The file stays after the listener is closed.
    UnixListener::bind(&path).map_err(io_error("binding", &path))?;
    Ok(scene)
}

/// Two directories whose names differ only in bytes that are not UTF-8 (G-7).
/// Linux only: macOS file systems may refuse such names.
#[cfg(target_os = "linux")]
pub fn non_utf8_names() -> Result<Scene, FixtureError> {
    use std::os::unix::ffi::OsStrExt;
    let scene = Scene::empty()?;
    for name in [b"x\xfe", b"x\xff"] {
        let dir = scene.project().join(OsStr::from_bytes(name));
        mkdir(&dir)?;
        write(&dir.join("pom.xml"), "<project/>\n")?;
    }
    Ok(scene)
}

/// Names that would recolour a terminal or start a new line, on directories
/// that hold a `pom.xml`, so that they appear in results (ADR-008 D4).
pub fn terminal_escapes() -> Result<Scene, FixtureError> {
    let scene = Scene::empty()?;
    for name in ["\u{1b}[31mred\u{1b}[0m", "line\nbreak"] {
        let dir = scene.project().join(name);
        mkdir(&dir)?;
        write(&dir.join("pom.xml"), "<project/>\n")?;
    }
    Ok(scene)
}

/// Fake secrets in a directory name and in package coordinates (G-5).
pub fn secrets_in_names() -> Result<Scene, FixtureError> {
    let mut scene = Scene::empty()?;
    let dir_name = Canary::new(CanaryKind::GithubToken, 902);
    let package = Canary::new(CanaryKind::AwsAccessKey, 903);
    let dir = scene.project().join(dir_name.value());
    mkdir(&dir)?;
    write(
        &dir.join("pom.xml"),
        &format!(
            "<project>\n  <groupId>com.example</groupId>\n  <artifactId>{}</artifactId>\n</project>\n",
            package.value()
        ),
    )?;
    scene.canaries.extend([dir_name, package]);
    Ok(scene)
}

fn write(path: &Path, text: &str) -> Result<(), FixtureError> {
    fs::write(path, text).map_err(io_error("writing", path))
}

fn mkdir(path: &Path) -> Result<(), FixtureError> {
    fs::create_dir_all(path).map_err(io_error("creating", path))
}

fn link(target: &Path, path: &Path) -> Result<(), FixtureError> {
    symlink(target, path).map_err(io_error("linking", path))
}

/// `mkfifo` is a program here because the system call needs `unsafe` or a crate.
fn fifo(path: &Path) -> Result<(), FixtureError> {
    let made = Command::new("mkfifo")
        .args([OsStr::new("-m"), OsStr::new("600"), path.as_os_str()])
        .status();
    match made {
        Ok(status) if status.success() => Ok(()),
        _ => Err(FixtureError::Helper("mkfifo")),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileTypeExt;

    use super::*;

    fn is_link(path: &Path) -> bool {
        fs::symlink_metadata(path).unwrap().is_symlink()
    }

    fn entries(path: &Path) -> usize {
        fs::read_dir(path).unwrap().count()
    }

    #[test]
    fn links_point_where_they_should() {
        let scene = links().unwrap();
        let p = scene.project();
        for name in ["file-out", "dir-out", "dir-in", "loop-a", "loop-b"] {
            assert!(is_link(&p.join(name)), "{name}");
        }
        let through = fs::read_to_string(p.join("file-out")).unwrap();
        assert_eq!(through, scene.canaries[0].value());
        assert!(p.join("dir-out/private.txt").is_file());
        assert!(p.join("dir-in").is_dir());
        assert!(fs::metadata(p.join("loop-a")).is_err());
    }

    #[test]
    fn the_victim_can_be_swapped_and_restored() {
        let made = swapped_directory().unwrap();
        assert!(made.victim().join("inside.txt").is_file());
        made.swap_in().unwrap();
        assert!(is_link(&made.victim()));
        assert!(made.victim().join("private.txt").is_file());
        made.swap_out().unwrap();
        assert!(!is_link(&made.victim()));
        assert!(made.victim().join("inside.txt").is_file());
    }

    #[test]
    fn the_swapper_really_swaps() {
        let made = swapped_directory().unwrap();
        let swapper = made.swap_repeatedly();
        let start = std::time::Instant::now();
        while swapper.swaps() < 10 {
            assert!(start.elapsed().as_secs() < 10, "no swaps");
            std::thread::yield_now();
        }
        drop(swapper);
        assert!(!is_link(&made.victim()));
    }

    #[test]
    fn configurations_are_what_they_claim() {
        let linked = config_linked_into_project().unwrap();
        assert!(is_link(&linked.config));
        let target = linked.config.canonicalize().unwrap();
        assert!(target.starts_with(linked.scene.project()));

        let pipe = config_is_fifo().unwrap();
        let kind = fs::symlink_metadata(&pipe.config).unwrap().file_type();
        assert!(kind.is_fifo());

        let secret = config_with_secret_key().unwrap();
        let text = fs::read(&secret.config).unwrap();
        assert_eq!(crate::find_leaks(&text, &secret.scene.canaries).len(), 1);
    }

    #[test]
    fn trees_have_the_requested_size() {
        assert_eq!(entries(&many_directories(300).unwrap().project()), 300);
        let deep = deep_tree(70).unwrap();
        let mut dir = deep.project();
        (0..70).for_each(|_| dir.push("d"));
        assert!(dir.join("pom.xml").is_file());
        let late = manifest_after_files(5).unwrap();
        let mut names: Vec<_> = fs::read_dir(late.project())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names.len(), 6);
        assert_eq!(names[5], "pom.xml");
    }

    #[test]
    fn special_files_are_special() {
        let scene = special_manifests().unwrap();
        let kind = |name: &str| {
            fs::symlink_metadata(scene.project().join(name))
                .unwrap()
                .file_type()
        };
        assert!(kind("fifo/pom.xml").is_fifo());
        assert!(kind("socket/pom.xml").is_socket());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_are_two_directories() {
        let scene = non_utf8_names().unwrap();
        assert_eq!(entries(&scene.project()), 2);
        for entry in fs::read_dir(scene.project()).unwrap() {
            assert!(entry.unwrap().file_name().to_str().is_none());
        }
    }

    #[test]
    fn names_carry_escapes_and_secrets() {
        let names = |scene: &Scene| -> String {
            fs::read_dir(scene.project())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        let escapes = names(&terminal_escapes().unwrap());
        assert!(escapes.contains('\u{1b}') && escapes.contains('\n'));
        let scene = secrets_in_names().unwrap();
        assert_eq!(
            crate::find_leaks(names(&scene).as_bytes(), &scene.canaries).len(),
            1
        );
    }
}
