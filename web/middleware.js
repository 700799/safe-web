import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';

// Sign-in is public; API routes run through Clerk (so auth() is populated) but each handler
// returns its own JSON 401 rather than being redirected to the sign-in HTML. Everything else
// (the app UI) requires a signed-in user.
const isPublic = createRouteMatcher(['/sign-in(.*)']);
const isApi = createRouteMatcher(['/api(.*)']);

export default clerkMiddleware(async (auth, req) => {
  if (!isPublic(req) && !isApi(req)) await auth.protect();
});

export const config = {
  matcher: ['/((?!_next|[^?]*\\.(?:ico|png|jpg|jpeg|gif|svg|css|js|txt|woff2?)).*)', '/(api)(.*)'],
};
