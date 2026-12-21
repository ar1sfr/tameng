package com.example.shop.web;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ImageController {

    private static final Map<String, String> SUPPLIERS =
            Map.of("north", "https://north.example.com/logo.png", "south", "https://south.example.com/logo.png");

    private final RestTemplate http = new RestTemplate();

    @GetMapping("/images/preview")
    public byte[] preview(@RequestParam String url) {
        return http.getForObject(url, byte[].class);
    }

    @GetMapping("/images/supplier")
    public byte[] supplier(@RequestParam String name) {
        String address = SUPPLIERS.get(name);
        if (address == null) {
            throw new IllegalArgumentException("unknown supplier");
        }
        return http.getForObject(address, byte[].class);
    }
}
