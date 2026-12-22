class T extends RuntimeException {
 T(String c) {
  Object x = new java.util.Random(); // vuln
  super(c);
  Object y = new java.util.Random(); // vuln
 }
 void next() { Object z = new java.util.Random(); // vuln
 }
}
