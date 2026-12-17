import { bindings, defineConfig, exports } from "cf/config";

export default defineConfig({
  worker: {
    name: "aegis-ps05",
    compatibilityDate: "2026-12-01",
    entrypoint: "src/index.ts",
    workersDev: true,
    previewUrls: false,
    observability: {
      enabled: false,
    },
    // Explicitly clear the previous hourly and daily schedules on rollout.
    triggers: [],
    env: {
      AUTH_MODE: bindings.text("clerk"),
      CLERK_JWT_KEY: bindings.secret(),
      GOOGLE_API_KEY: bindings.secret(),
      CACHE_SECRET: bindings.secret(),
      CLERK_ISSUER: bindings.text("https://next-pug-3354.clerk.accounts.dev"),
      ENABLE_DNS: bindings.text("false"),
      ENABLE_GOOGLE_KV: bindings.text("false"),
      INTEL_MONTHLY_LIMIT: bindings.text("60"),
      SCAN_MONTHLY_LIMIT: bindings.text("100"),
      THREAT_DB: bindings.d1({
        name: "aegis-threats",
        id: "3c76c27f-56ee-4458-85b8-e51a8e8beca1",
      }),
      REPUTATION: bindings.kv({ id: "d698dbcc5a0846b89d0dd514c4a185fc" }),
      PROVIDER_BUDGET: bindings.durableObject({
        // Keep the existing SQLite namespace and binding for both object IDs.
        worker: "aegis-ps05",
        exportName: "ProviderBudget",
      }),
      LIMITER: bindings.rateLimit({
        namespace: "50501",
        simple: {
          limit: 30,
          period: 60,
        },
      }),
    },
    exports: {
      ProviderBudget: exports.durableObject({
        storage: "sqlite",
      }),
    },
  },
});
