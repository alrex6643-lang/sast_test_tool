package sample.clean;

import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

/** v2.8 데이터 흐름 분석 오탐 회귀 — 외부 입력이 없는 싱크는 걸리면 안 된다. */
public class FpRegressV28 {
    private static final String TABLE = "users";
    private Statement stmt;

    /** 상수·리터럴로만 만든 질의 (SQL 삽입 아님) */
    public void constantQuery() throws Exception {
        String table = "orders";
        String sql = "SELECT * FROM " + table + " ORDER BY id";
        stmt.executeQuery(sql);
        stmt.executeUpdate("DELETE FROM " + TABLE + " WHERE expired = 1");
    }

    /** 정수 변환을 거친 값 (정화됨) */
    public void sanitizedLimit(HttpServletRequest request) throws Exception {
        int n = Integer.parseInt(request.getParameter("n"));
        stmt.executeQuery("SELECT * FROM t LIMIT " + n);
    }

    /** 고정 명령 실행 (명령어 삽입 아님) */
    public void fixedCommand() throws Exception {
        String cmd = "ls -la";
        Runtime.getRuntime().exec(cmd);
        Runtime.getRuntime().exec("whoami");
    }

    /** 리터럴 경로 파일 (경로 조작 아님) */
    public void fixedPath() throws Exception {
        String base = "/var/app/data";
        java.io.File f = new java.io.File(base);
        new java.io.FileInputStream(f);
    }
}
