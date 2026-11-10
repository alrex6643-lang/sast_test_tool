// v5.0.1 오탐 회귀: 인자가 모두 문자열 리터럴인 new Function / eval 은 동적 코드 실행이 아니다
const dynamicImport = new Function('specifier', 'return import(specifier)');
const one = eval('1 + 1');
module.exports = { dynamicImport, one };
import yaml from 'js-yaml';
export const cfg = yaml.load(await fs.readFile('./data/x.yml', 'utf8'));
