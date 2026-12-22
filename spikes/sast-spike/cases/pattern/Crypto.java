import java.security.*;
import java.util.Random;

class Crypto {
    static final String ALGORITHM = "SHA-1";
    byte[] md5(byte[] b) throws Exception { return MessageDigest.getInstance("MD5").digest(b); } // vuln
    byte[] lower(byte[] b) throws Exception { return MessageDigest.getInstance("md5").digest(b); } // vuln
    byte[] viaConstant(byte[] b) throws Exception { return MessageDigest.getInstance(ALGORITHM).digest(b); } // vuln
    byte[] qualified(byte[] b) throws Exception { return java.security.MessageDigest.getInstance("MD5").digest(b); } // vuln
    byte[] good(byte[] b) throws Exception { return MessageDigest.getInstance("SHA-256").digest(b); } // safe
    long token() { return new Random().nextLong(); } // vuln
    long strong() { return new SecureRandom().nextLong(); } // safe
    // MessageDigest.getInstance("MD5") in a comment
    String text() { return "MessageDigest.getInstance(\"MD5\")"; } // safe
}
