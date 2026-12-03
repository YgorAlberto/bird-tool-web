// Trecho minificado no estilo TanStack Start/React, usado para regressão:
// identificadores curtos, template literals, seletor CSS e query com placeholder.
import { createMutableStore as n } from "@tanstack/store";

const e = createMutableStore({});

export function init(client, router, store) {
  // ruído: argumento é um identificador, não uma rota
  store.delete(n);
  client.get(n);
  client.delete(`/${createMutableStore}`);

  // rota real: server function do TanStack Start
  const serverFn = `/_serverFn/${e}`;

  // rota real com parâmetro
  const report = "/api/v1/reports/${id}/export";

  // query com placeholder: valor não é parâmetro de rota
  const signup = `https://app.useapura.com/cadastro?plano=${plano}&ciclo=${mensal}`;

  // ruído: asset e seletor CSS dentro de string
  const chunk = `/assets/AuthLayout-DdfREChL.js`;
  const selector = ":localName:nth-child(http://app.useapura.com/${n})";

  return { serverFn, report, signup, chunk, selector, router };
}

const base = axios.create({ baseURL: "https://app.useapura.com" });
base.post("/api/v1/session/refresh", { token: "x" });
