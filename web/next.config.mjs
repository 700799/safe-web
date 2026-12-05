/** @type {import('next').NextConfig} */
const nextConfig = {
  // The scanner lives in GitHub Actions; this app is only the gate + viewer.
  reactStrictMode: true,
};

export default nextConfig;

// Make Cloudflare bindings (KV, R2, vars) available during `next dev` via getCloudflareContext().
import { initOpenNextCloudflareForDev } from '@opennextjs/cloudflare';
initOpenNextCloudflareForDev();
