import { compute } from '@prisma/composer-prisma-cloud';
import node from '@prisma/composer/node';

// The service declaration: the one doorway through which the running app
// gets its platform-assigned port (service.port()). Prisma Compute runs the
// built `dist/server.mjs`, with the packages its entry imports staged beside
// it (`dependencies: 'external'`), so both the declaration and the served
// `index.html` live in the build output.
export default compute({
  name: 'web',
  deps: {},
  build: node({
    module: import.meta.url,
    dir: './dist',
    entry: './server.mjs',
    dependencies: 'external',
  }),
});
