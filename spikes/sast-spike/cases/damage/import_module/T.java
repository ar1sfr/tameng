import module java.base;
class T {
 void a() { Object x = new java.util.Random(); // vuln
 }
}
