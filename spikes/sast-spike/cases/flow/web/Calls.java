package web;
import java.sql.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

class Calls {
    record Filter(String name, int page) {}
    private final Repo repo;
    private final Store store;
    JdbcTemplate jdbc;
    private String last;
    Calls(Repo repo, Store store) { this.repo = repo; this.store = store; }

    Object helper(@RequestParam String n) { return run(where(n)); }
    private String where(String v) { return "WHERE n='" + v + "'"; }
    private Object run(String w) { return jdbc.queryForList("SELECT * FROM t " + w); } // vuln

    Object safeHelper(@RequestParam String n) { return only("name"); }
    private Object only(String c) { return jdbc.queryForList("SELECT " + c + " FROM t"); } // safe

    Object crossFile(@RequestParam String n) { return repo.find(n); }
    Object viaInterface(@RequestParam String n) { return store.load(n); }
    Object body(@RequestBody Filter f) { return jdbc.queryForList("SELECT '" + f.name() + "'"); } // vuln
    Object bodyNumber(@RequestBody Filter f) { return jdbc.queryForList("SELECT * FROM t LIMIT " + f.page()); } // safe
    void remember(@RequestParam String n) { this.last = n; }
    Object recall() { return jdbc.queryForList("SELECT '" + last + "'"); } // vuln
    Object recursive(@RequestParam String n) { return jdbc.queryForList(wrap(n, 3)); } // vuln
    private String wrap(String s, int k) { return k == 0 ? s : wrap("(" + s + ")", k - 1); }
    Object lookalike(@RequestParam String n, Report r) { return r.queryForList("title " + n); } // safe
}
