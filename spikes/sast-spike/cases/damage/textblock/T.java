class T {
 void a() {
  String s = """
    a\n/* b
    """;
  Object x = new java.util.Random(); // vuln
 }
 void next() { Object z = new java.util.Random(); // vuln
 }
 /* end */
}
