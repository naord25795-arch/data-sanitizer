/* ============================================================================
 *  Site / app configuration — read by the app (/app), the extension and the
 *  landing page (/). Edit this ONE file; no rebuild needed.
 * ========================================================================== */
window.SANITIZER_CONFIG = {
  /* Lemon Squeezy → each product/variant → Share → Checkout link. LIVE links. */
  checkout: {
    monthly:  'https://datasanitizer.lemonsqueezy.com/checkout/buy/5f7ab098-0fa2-4b1e-961b-790a910161a5',
    yearly:   'https://datasanitizer.lemonsqueezy.com/checkout/buy/60ae41ea-d046-4844-969c-fd6f479199b5',
    lifetime: 'https://datasanitizer.lemonsqueezy.com/checkout/buy/bb4ec848-d49c-4008-8ed2-dd1101308d47'
  },

  /* Lifetime "launch offer" badge. Keep it HONEST: a real number of seats left, or
   * null to hide the badge. Hidden until real sales make "N left" meaningful. */
  lifetime_offer: { total: 100, left: null },

  /* One address for everything: support, bugs, privacy requests, team licensing. */
  support_email: 'support@datasanitizer.app',

  site_url: 'https://datasanitizer.app/',
  chrome_extension_url: 'https://chromewebstore.google.com/detail/ejcebfipklopomlfmjllegiapddaklee',

  /* Free-trial lead capture AND in-app feedback / bug reports (Formspree AJAX endpoint).
   * Sends ONLY what the user typed + optional diagnostics — never log data. */
  trial_webhook: 'https://formspree.io/f/xjykbjzg',
  feedback_webhook: 'https://formspree.io/f/xjykbjzg',

  /* Anonymous product analytics (PostHog, EU cloud). Empty key = completely off.
   * Events carry feature names and bucketed counts only — never text or values.
   * Setup: see ANALYTICS.md (create project → Settings → "Discard client IP data" ON). */
  analytics: { provider: 'posthog', host: 'https://eu.i.posthog.com', key: 'phc_vS3HH3EBqKkcP4NxdSKyHui7qKmtQJx8zoe8NKBGp3wD' },

  /* Top-of-page launch banner on the landing page. Shows only inside [from, until)
   * and only when `url` is set. Product Hunt days start 00:01 PT (07:01 UTC). */
  launch_banner: {
    text: '🚀 We’re live on Product Hunt today',
    cta:  'Support the launch →',
    url:  'https://www.producthunt.com/posts/log-data-privacy-sanitizer',
    from: '2026-09-17T07:01:00Z',
    until:'2026-09-18T07:01:00Z'
  }
};
