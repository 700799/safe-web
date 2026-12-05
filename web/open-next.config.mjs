import { defineCloudflareConfig } from '@opennextjs/cloudflare/config';

// Default OpenNext → Cloudflare Workers build. R2/KV are used directly via getCloudflareContext(),
// so no incremental-cache binding is required here.
export default defineCloudflareConfig({});
