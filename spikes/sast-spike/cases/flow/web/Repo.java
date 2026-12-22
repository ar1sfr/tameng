package web;
import java.sql.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

class Repo {
    private final JdbcTemplate jdbc;
    Repo(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    Object find(String name) {
        String sql = "SELECT * FROM t WHERE n='" + name + "'";
        return jdbc.queryForList(sql); // vuln
    }
    Object unused(String name) { return jdbc.queryForList("SELECT '" + name + "'"); } // unknown
}
interface Store { Object load(String key); }
class JdbcStore implements Store {
    JdbcTemplate jdbc;
    public Object load(String key) { return jdbc.queryForList("SELECT '" + key + "'"); } // vuln
}
class Report { Object queryForList(String s) { return s; } }
