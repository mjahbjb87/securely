package com.example.securepay;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class HealthController {

    @Autowired
    private DataSource dataSource;

    @GetMapping("/health")
    public Map<String, String> checkHealth() {
        try (Connection conn = dataSource.getConnection()) {
            return Map.of("status", "OK", "db", "Connected");
        } catch (SQLException e) {
            return Map.of("status", "OK", "db", "Disconnected");
        }
    }
}
