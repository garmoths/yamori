// The name of the product stands in internal/build/build.go and nowhere else. The server
// writes it into the page, and the logo is drawn from its letters.
export const NAME = globalThis.document?.querySelector?.('meta[name="application-name"]')?.content || 'Yamori';
