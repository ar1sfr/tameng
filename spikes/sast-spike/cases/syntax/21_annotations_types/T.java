import java.lang.annotation.*; import java.util.*; class T { @Target(ElementType.TYPE_USE) @interface N {} List<@N String> l; @N String @N [] a; }
