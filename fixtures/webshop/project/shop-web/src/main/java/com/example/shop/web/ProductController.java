package com.example.shop.web;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductController {

    private final JdbcTemplate jdbc;

    public ProductController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/products/search")
    public List<Map<String, Object>> search(@RequestParam String name) {
        String sql = "SELECT id, name FROM product WHERE name = '" + name + "'";
        return jdbc.queryForList(sql);
    }

    @GetMapping("/products/by-name")
    public List<Map<String, Object>> byName(@RequestParam String name) {
        String sql = "SELECT id, name FROM product WHERE name = ?";
        return jdbc.queryForList(sql, name);
    }
}
