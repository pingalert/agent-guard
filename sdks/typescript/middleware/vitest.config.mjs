// `@pingalert/agent-guard-attach` is the in-repo client; resolve it from source so the tests need no install.
export default {
  resolve: { alias: { "@pingalert/agent-guard-attach": new URL("../src/index.ts", import.meta.url).pathname } },
};
