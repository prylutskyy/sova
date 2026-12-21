import { installNetShieldMainWorld } from '../src/interceptors/net-shield-main';

export default defineContentScript({
  matches: ['<all_urls>'],
  runAt: 'document_start',
  world: 'MAIN',
  main() {
    installNetShieldMainWorld(window);
  },
});
