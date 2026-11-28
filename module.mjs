import { appRoot } from '@prisma/composer';
import web from './service.mjs';

// The app root: the entry `prisma deploy` and `prisma dev` load. Its name
// decides which project on Prisma Cloud the app deploys to.
export default appRoot('cl999-prisma', ({ provision }) => {
  provision(web);
});
