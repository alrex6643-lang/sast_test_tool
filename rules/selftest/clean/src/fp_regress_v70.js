// v7.0 오탐 회귀 코퍼스 — 최상위 const 상수로만 만든 질의는 보고하지 않는다
const path = require("path");
const tableName = "users";
function constOnly(db) {
  db.query(`SELECT * FROM ${tableName} WHERE id=1`);
  db.query("SELECT * FROM " + tableName + " WHERE dir='" + path.sep + "'");
}
module.exports = { constOnly };
