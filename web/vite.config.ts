import {defineConfig} from 'vite';

// The embedded server permits same-origin assets, not data: fonts/images.
// Keep even small dependency assets as content-hashed local files.
export default defineConfig({build:{assetsInlineLimit:0}});
