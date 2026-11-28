/** @type {import('next').NextConfig} */
export default {
  // The package is linked from the monorepo here; a normal install needs none of this.
  outputFileTracingRoot: new URL('../..', import.meta.url).pathname,
};
