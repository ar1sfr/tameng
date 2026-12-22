class Own {
    static class Random { long nextLong() { return 4; } }
    static class MessageDigest { static String getInstance(String s) { return s; } }
    long own() { return new Random().nextLong(); } // safe
    String ownDigest() { return MessageDigest.getInstance("MD5"); } // safe
}
