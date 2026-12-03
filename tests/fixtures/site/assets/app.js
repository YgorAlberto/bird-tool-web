/* CORS + autenticação */
const api = axios.create({
  baseURL: 'https://api.example.com/v1',
  headers: { 'Content-Type': 'application/json' }
});

const otherClient = axios.create({ baseURL: '/api/v2' });

export async function loadUser(userId) {
  // rota com template literal resolvida
  const user = await api.get(`/users/${userId}`);
  // concatenação com variável não resolvida
  const orders = await api.post('/users/' + userId + '/orders', { sku: 'x', qty: 2 });
  // base declarada relativa
  const metrics = await otherClient.get('/metrics/summary?range=7d');
  // fetch com method
  await fetch('/api/v1/auth/refresh', { method: 'POST', body: JSON.stringify({ refreshToken: 'x', scope: 'all' }), headers: { 'X-API-Key': 'k' } });
  // fetch relativo sem barra inicial e base única
  await api.get('health');
  return { user, orders, metrics };
}

const xhr = new XMLHttpRequest();
xhr.open('DELETE', '/api/v1/sessions/current');

$.ajax({ url: '/api/v1/leads', type: 'POST', data: { email: 'a@b.co' } });

const socket = new WebSocket('wss://realtime.example.com/ws/v1');
const feed = new EventSource('/api/v1/events');

router.get('/api/v3/internal/report/:reportId', handler);
app.post("/api/v3/internal/report", handler2);

api.interceptors.request.use((config) => {
  config.headers.Authorization = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature';
  return config;
});

// ruído esperado: não deve virar endpoint
const css = '/assets/style.css';
const page = '/blog/post-1';
const about = '/sobre-nos';
const broken = '/api/v1/users/${';
const concatBroken = '/api/v1/' + base + '/x';
const external = 'https://api.partner.example.net/v1/things';
const secret = "AKIAIOSFODNN7EXAMPLE";
const password = "password: 'S3nh4-Super-Secreta-2024'";
const redirectTo = window.location.href = '/api/v1/redirect/after-login';
const nav = router.push('/painel/contas');

// Renderização no cliente (fixture) — sink de DOM e storage de token
function render(html) {
  document.getElementById('out').innerHTML = html;
  localStorage.setItem('access_token', 'placeholder');
  document.cookie = 'sid=abc; path=/';
}
// TODO: remover debug de produção antes do release
