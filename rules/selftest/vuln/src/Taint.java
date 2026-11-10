package sample.vuln;

import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

/** v2.8 데이터 흐름 분석 — 외부 입력이 변수를 거쳐 싱크에 닿는 경우는 반드시 '확정'으로 잡혀야 한다. */
public class Taint {
    private Statement stmt;

    public void multiLine(HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        stmt.executeQuery(
            "SELECT * FROM users WHERE id='" + id + "'");
    }

    public void builder(HttpServletRequest request) throws Exception {
        StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE ");
        sb.append(request.getParameter("w"));
        String sql = sb.toString();
        stmt.executeQuery(sql + " ORDER BY 1");
    }

    public void fromParam(String userCmd) throws Exception {
        String cmd = "ping " + userCmd;
        Runtime.getRuntime().exec(cmd);
    }
}
