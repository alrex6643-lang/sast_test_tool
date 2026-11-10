public class Login {
  private static final String DB_PASSWORD = "P@ssw0rd1234";
  static SimpleDateFormat SDF = new SimpleDateFormat("yyyyMMdd");
  public void login(HttpServletRequest request, HttpServletResponse response) {
    try {
      String id = request.getParameter("id");
      stmt.executeQuery("SELECT * FROM users WHERE id='" + id + "'");
      String host = request.getParameter("host");
      Runtime.getRuntime().exec("ping " + host);
      MessageDigest md = MessageDigest.getInstance("MD5");
      Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
      response.sendRedirect(request.getParameter("url"));
      new File(base + request.getParameter("f"));
      if (id.equals("admin")) { System.out.println("login ok"); }
    } catch (Exception e) {
      e.printStackTrace();
    }
  }
}
