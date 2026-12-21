package com.example.shop.web;

class ReleaseNotesTest {

    private static final String TOKEN = "@@canary:github-token:1@@";

    void usesToken() {
        assert !TOKEN.isEmpty();
    }
}
