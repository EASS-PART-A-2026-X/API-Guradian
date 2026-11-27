import { createServer } from "node:http";

// A deterministic local target exercises the real backend HTTP scanner.
const server = createServer((request, response) => {
  response.setHeader("Content-Type", "application/json");
  response.setHeader("X-Content-Type-Options", "nosniff");
  if (request.url === "/health") {
    response.end(JSON.stringify({ status: "ok" }));
    return;
  }
  if (request.url === "/leaky") {
    response.end(
      JSON.stringify({ users: [{ password: "synthetic-fixture-credential" }] }),
    );
    return;
  }
  if (request.url === "/protected") {
    response.statusCode = 401;
    response.end(JSON.stringify({ detail: "Authentication required" }));
    return;
  }
  response.statusCode = 404;
  response.end(JSON.stringify({ detail: "Not found" }));
});
server.listen(8012, "127.0.0.1");
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => server.close(() => process.exit(0)));
