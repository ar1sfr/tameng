package web;
import java.sql.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

class Basic {
    private static final String TABLE = "product";
    private static final Set<String> COLUMNS = Set.of("id", "name");
    JdbcTemplate jdbc;

    Object direct(@RequestParam String n) { return jdbc.queryForList("SELECT * FROM t WHERE n='" + n + "'"); } // vuln
    Object bound(@RequestParam String n) { return jdbc.queryForList("SELECT * FROM t WHERE n=?", n); } // safe
    Object constant() { return jdbc.queryForList("SELECT * FROM " + TABLE); } // safe
    Object number(@RequestParam long id) { return jdbc.queryForList("SELECT * FROM t WHERE id=" + id); } // safe
    Object parsed(@RequestParam String id) {
        int n = Integer.parseInt(id);
        return jdbc.queryForList("SELECT * FROM t WHERE id=" + n); // safe
    }
    Object overwritten(@RequestParam String n) {
        String s = n;
        s = "fixed";
        return jdbc.queryForList("SELECT * FROM t WHERE n='" + s + "'"); // safe
    }
    Object branch(@RequestParam String n, @RequestParam boolean b) {
        String s = "fixed";
        if (b) { s = n; }
        return jdbc.queryForList("SELECT * FROM t WHERE n='" + s + "'"); // vuln
    }
    Object loop(@RequestParam String n) {
        String a = "x", b = "y";
        for (int i = 0; i < 3; i++) { b = a; a = n; }
        return jdbc.queryForList("SELECT * FROM t WHERE n='" + b + "'"); // vuln
    }
    Object builder(@RequestParam String n) {
        StringBuilder q = new StringBuilder("SELECT * FROM t WHERE n='");
        q.append(n).append("'");
        return jdbc.queryForList(q.toString()); // vuln
    }
    Object textBlock(@RequestParam String n) {
        String q = """
            SELECT * FROM t
            WHERE n = '%s'
            """.formatted(n);
        return jdbc.queryForList(q); // vuln
    }
    Object format(@RequestParam String n) { return jdbc.queryForList(String.format("SELECT '%s'", n)); } // vuln
    Object mapped(@RequestParam String sort) {
        String c = switch (sort) { case "name" -> "name"; default -> "id"; };
        return jdbc.queryForList("SELECT * FROM t ORDER BY " + c); // safe
    }
    Object allowList(@RequestParam String sort) {
        if (!COLUMNS.contains(sort)) { throw new IllegalArgumentException(); }
        return jdbc.queryForList("SELECT * FROM t ORDER BY " + sort); // safe
    }
    void lambda(@RequestParam List<String> names) {
        names.forEach(n -> jdbc.update("DELETE FROM t WHERE n='" + n + "'")); // vuln
    }
    Object statement(@RequestParam String n, Connection db) throws SQLException {
        try (var q = db.createStatement()) {
            return q.executeQuery("SELECT * FROM t WHERE n='" + n + "'"); // vuln
        }
    }
    Object prepared(@RequestParam String n, Connection db) throws SQLException {
        return db.prepareStatement("SELECT * FROM t WHERE n='" + n + "'"); // vuln
    }
}
