class T { static String f(String o) { return switch (o) { case "a" -> "1"; case null, default -> "d"; }; } }
