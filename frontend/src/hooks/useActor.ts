import { useEffect, useState } from "react";

const KEY = "agentsentinel.analyst";
const EVENT = "agentsentinel:analyst";

/**
 * The analyst name recorded in the audit trail as `analyst:<name>`. v0.1 has no user accounts, so
 * this is a self-declared label kept in localStorage, not an identity. Real sign-in is out of scope.
 */
export function getActor(): string {
  const v = window.localStorage.getItem(KEY);
  return v && /^[A-Za-z0-9._-]{1,40}$/.test(v) ? v : "console";
}

export function setActor(name: string) {
  const clean = name.trim().replace(/[^A-Za-z0-9._-]/g, "").slice(0, 40);
  window.localStorage.setItem(KEY, clean || "console");
  window.dispatchEvent(new Event(EVENT));
}

export function useActor(): string {
  const [actor, set] = useState(getActor);
  useEffect(() => {
    const update = () => set(getActor());
    window.addEventListener(EVENT, update);
    window.addEventListener("storage", update);
    return () => {
      window.removeEventListener(EVENT, update);
      window.removeEventListener("storage", update);
    };
  }, []);
  return actor;
}
