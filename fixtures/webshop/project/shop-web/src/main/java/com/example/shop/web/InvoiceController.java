package com.example.shop.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class InvoiceController {

    private static final Path INVOICES = Path.of("/srv/shop/invoices");

    @GetMapping("/invoices/download")
    public byte[] download(@RequestParam String file) throws IOException {
        Path path = INVOICES.resolve(file);
        return Files.readAllBytes(path);
    }

    @GetMapping("/invoices/show")
    public byte[] show(@RequestParam String file) throws IOException {
        Path path = INVOICES.resolve(file).normalize();
        if (!path.startsWith(INVOICES)) {
            throw new IllegalArgumentException("invalid invoice name");
        }
        return Files.readAllBytes(path);
    }

    @GetMapping("/invoices/print")
    public int print(@RequestParam String printer) throws IOException, InterruptedException {
        Process process = new ProcessBuilder("sh", "-c", "lp -d " + printer + " invoice.pdf").start();
        return process.waitFor();
    }

    @GetMapping("/invoices/queue")
    public int queue() throws IOException, InterruptedException {
        Process process = new ProcessBuilder("lpstat", "-o").start();
        return process.waitFor();
    }
}
