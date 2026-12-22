class T { byte[] hidden(byte[] b) throws Exception { // note \u000a return java.security.MessageDigest.getInstance("MD5").digest(b); 
 } }
