// 오탐 회귀 코퍼스 (v2.1) - Java. 검출 0건이어야 한다.
public class FpRegressV21 {
    public void loop(java.util.Queue<String> q) {
        while (true) {                       // break 가 있는 정상 루프
            String s = q.poll();
            if (s == null) break;
            handle(s);
        }
    }
    public String xml(String name) {
        return "<user>" + escapeXml(name) + "</user>";      // 이스케이프된 값
    }
    public void log(Exception e, java.io.PrintWriter pw) {
        e.printStackTrace(pw);               // 로그 파일로 출력
    }
}
