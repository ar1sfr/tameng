class T { String s = """
    a\n/* b
    """;
  byte[] hidden(byte[] b) throws Exception { return java.security.MessageDigest.getInstance("MD5").digest(b); }
  /* end */ }
