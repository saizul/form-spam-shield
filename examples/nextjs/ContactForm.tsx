"use client";
import { useEffect, useRef } from "react";
import { protectForm } from "form-spam-shield/browser";

export function ContactForm() {
  const ref = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (!ref.current) return;
    const handle = protectForm(ref.current, { tokenUrl: "/api/form-token" });
    return () => void handle.then((h) => h.destroy());
  }, []);

  return (
    <form ref={ref} method="post" action="/api/contact">
      <input name="name" required />
      <input name="email" type="email" required />
      <textarea name="message" required />
      <button>Send</button>
    </form>
  );
}
