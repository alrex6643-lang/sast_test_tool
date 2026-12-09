package regress;
/* v7.0 오탐 회귀 코퍼스 — 컴파일 타임 상수식 · 파일 수준 상수(camelCase final 필드)로만 만든 질의·명령은 보고하지 않는다 */
public class FpRegressV70 {
    private static final String tableName = "users";
    private final String orderBy = " ORDER BY id";
    private static final String UPPER_CONST = "accounts";
    public void camelConst(java.sql.Statement stmt) throws Exception {
        stmt.executeQuery("SELECT * FROM " + tableName + " WHERE id=1" + orderBy);
        stmt.executeQuery("SELECT * FROM " + UPPER_CONST + " WHERE id=1");
    }
    public void clsName(java.sql.Statement stmt) throws Exception {
        stmt.executeQuery("SELECT * FROM log WHERE src='" + FpRegressV70.class.getSimpleName() + "'");
        stmt.executeQuery("SELECT * FROM t WHERE s='" + Status.ACTIVE.name() + "' AND n=" + Integer.toString(10));
    }
    public void cmd() throws Exception {
        Runtime.getRuntime().exec("ls -l " + tableName + File.separator + "log");
    }
    enum Status { ACTIVE, CLOSED }
}
