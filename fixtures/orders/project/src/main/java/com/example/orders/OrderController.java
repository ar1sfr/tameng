package com.example.orders;

import module java.sql;

import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.QueryValue;
import java.util.ArrayList;
import java.util.List;

@Controller("/orders")
public class OrderController {

    record Order(long id, String status) {}

    private final DataSource orders;

    OrderController(DataSource orders) {
        this.orders = orders;
    }

    @Get("/search")
    List<Order> search(@QueryValue String status) throws SQLException {
        try (Connection db = orders.getConnection(); Statement query = db.createStatement()) {
            return read(query.executeQuery("SELECT id, status FROM orders WHERE status = '" + status + "'"));
        }
    }

    @Get("/by-status")
    List<Order> byStatus(@QueryValue String status) throws SQLException {
        try (Connection db = orders.getConnection();
                PreparedStatement query = db.prepareStatement("SELECT id, status FROM orders WHERE status = ?")) {
            query.setString(1, status);
            return read(query.executeQuery());
        }
    }

    static String describe(Object value) {
        return switch (value) {
            case Order(long id, _) when id > 0 -> "order " + id;
            case Order _ -> "new order";
            default -> "unknown";
        };
    }

    private static List<Order> read(ResultSet rows) throws SQLException {
        List<Order> found = new ArrayList<>();
        while (rows.next()) {
            found.add(new Order(rows.getLong(1), rows.getString(2)));
        }
        return found;
    }
}
