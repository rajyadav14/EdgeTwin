import http from 'k6/http';
import { check, sleep } from 'k6';
export const options = {
  stages: [
    { duration: '20s', target: 20 },
    { duration: '40s', target: 50 },
    { duration: '20s', target: 0 },
  ],
};
export default function () {
  const res = http.get(__ENV.TARGET_URL || 'http://localhost:8501/_stcore/health');
  check(res, { 'service healthy': (r) => r.status === 200 });
  sleep(1);
}
