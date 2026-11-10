public class Flow {
  public void download(HttpServletRequest request) {
    String name = request.getParameter("f");
    String path = baseDir + name;
    new File(path);
  }
}
