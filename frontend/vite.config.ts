declare const process: {env:Record<string,string|undefined>};
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
export default defineConfig({plugins:[react(),tailwindcss()],server:{proxy:{'/api':{target:process.env.SOAR_API_TARGET||'http://127.0.0.1:8017',proxyTimeout:120000}}},build:{rollupOptions:{output:{manualChunks:{charts:['recharts'],animation:['motion/react','framer-motion','gsap'],flow:['@xyflow/react'],react:['react','react-dom','react-router-dom','@tanstack/react-query']}}}}});
