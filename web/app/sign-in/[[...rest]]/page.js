import { SignIn } from '@clerk/nextjs';

// Clerk renders the sign-in UI here. Enable "Bot protection" (Turnstile) in the Clerk Dashboard
// so sign-in and sign-up are CAPTCHA-gated as well as each scan request.
export default function SignInPage() {
  return (
    <div id="gate">
      <div className="gate-card">
        <span className="brand-mark" aria-hidden="true" />
        <h1>safe-web</h1>
        <p>Sign in to run a security scan.</p>
        <SignIn />
      </div>
    </div>
  );
}
