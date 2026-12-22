import java.lang.annotation.*;
class T {
 @Target(ElementType.TYPE_USE) @interface N {}
 void a(String @N ... s) { Object x = new java.util.Random(); // vuln
 }
 void next() { Object z = new java.util.Random(); // vuln
 }
}
