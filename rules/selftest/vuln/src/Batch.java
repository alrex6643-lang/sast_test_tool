public class Batch {
  String db = "jdbc:mysql://prod-db.example.go.kr:3306/main";
  @Scheduled(cron="0 0 * * * *")
  void purge() {
    jdbc.execute("DELETE FROM orders");
    jdbc.execute("TRUNCATE TABLE audit_log");
    mailSender.sendMail(user.getEmail(), "안내");
    // DROP TABLE t;  <- 주석이라 잡히면 안 됨
  }
}
