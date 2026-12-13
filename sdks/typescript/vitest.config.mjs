// `@pingalert/agent-guard-attach` is this package; resolve it from source so the tests need no install.
export default {
  resolve: { alias: { "@pingalert/agent-guard-attach": new URL("./src/index.ts", import.meta.url).pathname } },
};
