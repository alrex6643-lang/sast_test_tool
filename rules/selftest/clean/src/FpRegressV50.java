package clean;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;

/** v5.0.1 오탐 회귀: 파일 PrintWriter 출력 (서블릿 응답 XSS 로 잡히면 안 됨) */
public class FpRegressV50 {

    public void writeLog(File home, String line) throws IOException {
        File logFile = new File(home, "/app/log.txt");
        try (PrintWriter pw = new PrintWriter(logFile)) {
            pw.println(line);                                  // 응답이 아니라 파일에 쓴다 → XSS 아님
        }
    }
}
