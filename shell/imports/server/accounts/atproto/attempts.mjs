// Server-only, single-process authorization attempt registry. No PDS tokens are stored here.
export class AtprotoLoginAttempts {
  constructor({ random, now = Date.now, ttl = 600000, limit = 64, perOwner = 3 }) {
    this.random = random;
    this.now = now;
    this.ttl = ttl;
    this.limit = limit;
    this.perOwner = perOwner;
    this.attempts = new Map();
    this.states = new Map();
  }

  remove(entry) {
    this.attempts.delete(entry.id);
    if (entry.state) this.states.delete(entry.state);
    entry.clear?.();
  }

  sweep() {
    for (const entry of this.attempts.values()) {
      if (entry.expires <= this.now()) this.remove(entry);
    }
  }

  begin(owner) {
    this.sweep();
    if (this.attempts.size >= this.limit ||
        [...this.attempts.values()].filter(entry => entry.owner === owner).length >= this.perOwner) {
      throw new Error("Too many pending login attempts");
    }
    const entry = {
      id: this.random(), secret: this.random(), browserSecret: this.random(), owner,
      expires: this.now() + this.ttl, phase: "pending",
    };
    this.attempts.set(entry.id, entry);
    return entry;
  }

  bindState(entry, state) {
    this.sweep();
    if (this.attempts.get(entry.id) !== entry || entry.phase !== "pending" ||
        entry.state || !state || this.states.has(state)) {
      throw new Error("Invalid OAuth state registration");
    }
    entry.state = state;
    this.states.set(state, entry);
  }

  bindBrowser(id, secret) {
    this.sweep();
    const entry = this.attempts.get(id);
    if (!entry || entry.secret !== secret || entry.phase !== "pending" ||
        !entry.state || entry.browserBound) return undefined;
    entry.browserBound = true;
    return entry;
  }

  claim(state, verifyBrowser) {
    this.sweep();
    const entry = this.states.get(state);
    if (!entry || entry.phase !== "pending" || !entry.browserBound ||
        !verifyBrowser(entry)) return undefined;
    this.states.delete(state);
    entry.phase = "verifying";
    return entry;
  }

  complete(entry, did) {
    this.sweep();
    if (this.attempts.get(entry.id) !== entry || entry.phase !== "verifying") return false;
    entry.did = did;
    entry.phase = "ready";
    return true;
  }

  fail(entry) {
    if (this.attempts.get(entry.id) === entry) this.remove(entry);
  }

  find(id, secret, owner) {
    this.sweep();
    const entry = this.attempts.get(id);
    return entry && entry.secret === secret && entry.owner === owner ? entry : undefined;
  }

  consume(id, secret, owner) {
    const entry = this.find(id, secret, owner);
    if (!entry || entry.phase !== "ready") return undefined;
    this.remove(entry);
    return entry.did;
  }
}
