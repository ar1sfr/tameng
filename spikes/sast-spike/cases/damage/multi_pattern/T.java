class T {
 record A(int v) {}
 record B(int v) {}
 int f(Object o) {
  Object w = new java.util.Random(); // vuln
  return switch (o) {
   case A(_), B(_) -> { Object x = new java.util.Random(); // vuln
 yield 1; }
   default -> { Object y = new java.util.Random(); // vuln
 yield 0; }
  };
 }
 void next() { Object z = new java.util.Random(); // vuln
 }
}
