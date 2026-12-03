import { x } from '/assets/app.js';
const cfg = { apiUrl: "/api/v4/edge", webhook: "/api/v4/hooks/receive" };
fetch(cfg.apiUrl + "/ping", { method: "PUT" });
export default cfg;
