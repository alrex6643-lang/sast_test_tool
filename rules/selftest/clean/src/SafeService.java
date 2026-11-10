package sample;

/**
 * 안전한 코드 묶음. 자체검증에서 이 파일은 검출 0건이어야 한다.
 * 문서 주석에 예시 URL http://example.internal/x 가 있어도 통신이 아니다.
 */
public class SafeService {
    // 과거 코드: stmt.executeQuery("SELECT * FROM t WHERE id='" + id + "'");
    /* 과거 방식
       MessageDigest.getInstance("MD5");
       Runtime.getRuntime().exec("ping " + host);
    */
    private static final String NOTE = "a // 문자열 안의 슬래시는 주석이 아니다";
    private static final SecureRandom RNG = new SecureRandom();

    public List<Dto> find(Connection conn, String id) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        return map(ps.executeQuery());
    }

    public boolean isAdmin(String name) {
        return "admin".equals(name);
    }

    public byte[] encode(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    public String digest(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return Base64.getEncoder().encodeToString(md.digest(data));
    }

    public Cipher cipher(SecretKey key) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        return c;
    }

    public Document parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        return dbf.newDocumentBuilder().parse(in);
    }

    public void download(HttpServletRequest request, Path base) throws IOException {
        String name = request.getParameter("f");
        Path p = base.resolve(name).normalize();
        if (!p.startsWith(base)) throw new SecurityException("경로 이탈");
        Files.copy(p, System.out);
    }

    public void redirect(HttpServletResponse response, String key) throws IOException {
        response.sendRedirect(ALLOWED.getOrDefault(key, "/"));
    }

    public void cookie(HttpServletResponse response) {
        Cookie c = new Cookie("SESSION", token());
        c.setHttpOnly(true);
        c.setSecure(true);
        response.addCookie(c);
    }

    private String token() {
        byte[] b = new byte[32];
        RNG.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public void handle() {
        try (BufferedReader br = Files.newBufferedReader(Paths.get("conf/app.properties"))) {
            br.readLine();
        } catch (IOException e) {
            log.error("설정 읽기 실패", e);
            throw new IllegalStateException("E5001");
        }
    }

    static final DateTimeFormatter F = DateTimeFormatter.ofPattern("yyyyMMdd");
}

class LogLabels {
    // 로그 라벨은 자격증명이 아니다 (표현식 중간의 문자열)
    void run(Object util, Object pdfNoPwdFile) {
        String label = "pdfNoPwdFile : " + util.toString() + "1";
        //encPwd = shaPasswordEncoder.encode(loginVo.getPswd());
    }
}

class ConstantCompare {
    static final String MODE = "prod";
    boolean isDev() { return MODE.equals("dev"); }          // 상수끼리 비교: null 불가
    void render(Element el, String userHtml) { el.innerHTML = DOMPurify.sanitize(userHtml); }
}
