// @vitest-environment happy-dom
import { describe, expect, it, vi } from "vitest";
import { protectForm } from "../src/browser.js";
import { computeJsProof } from "../src/proof.js";

function makeForm(): HTMLFormElement {
  document.body.innerHTML = '<form><input name="email"><textarea name="message"></textarea></form>';
  return document.querySelector("form")!;
}

const values = (form: HTMLFormElement) => Object.fromEntries(new FormData(form) as unknown as Iterable<[string, string]>);

describe("protectForm", () => {
  it("adds honeypot, token and proof fields", async () => {
    const form = makeForm();
    await protectForm(form, { token: "v1.abc.nonce.sig" });
    const v = values(form);
    expect(v).toMatchObject({ fss_website: "", fss_token: "v1.abc.nonce.sig", fss_js: "" });
    const hp = form.querySelector<HTMLInputElement>('input[name="fss_website"]')!;
    expect(hp.tabIndex).toBe(-1);
    expect(hp.autocomplete).toBe("off");
    expect(hp.closest("div")?.getAttribute("aria-hidden")).toBe("true");
  });

  it("sets the JS proof only after interaction", async () => {
    const form = makeForm();
    await protectForm(form, { token: "tok-1" });
    expect(values(form).fss_js).toBe("");
    form.querySelector("textarea")!.dispatchEvent(new Event("keydown", { bubbles: true }));
    expect(values(form).fss_js).toBe(computeJsProof("tok-1"));
  });

  it("fetches the token and field names from tokenUrl", async () => {
    const form = makeForm();
    const fetchMock = vi.fn(async () =>
      Response.json({ token: "tok-2", fieldNames: { honeypot: "hp", token: "t", proof: "p" } }),
    );
    await protectForm(form, { tokenUrl: "/api/form-token", fetch: fetchMock as unknown as typeof fetch });
    expect(fetchMock).toHaveBeenCalledWith("/api/form-token", { credentials: "same-origin", cache: "no-store" });
    expect(values(form)).toMatchObject({ hp: "", t: "tok-2", p: "" });
  });

  it("refresh() swaps the token and updates the proof", async () => {
    const form = makeForm();
    const handle = await protectForm(form, { token: "old" });
    form.dispatchEvent(new Event("pointerdown"));
    await handle.refresh("new");
    expect(values(form)).toMatchObject({ fss_token: "new", fss_js: computeJsProof("new") });
  });

  it("destroy() removes the fields", async () => {
    const form = makeForm();
    const handle = await protectForm(form, { token: "x" });
    handle.destroy();
    expect(Object.keys(values(form))).toEqual(["email", "message"]);
  });

  it("validates input and token responses", async () => {
    await expect(protectForm(makeForm(), {})).rejects.toThrow(/token/);
    // @ts-expect-error runtime validation
    await expect(protectForm(null, { token: "x" })).rejects.toThrow(/form element/);
    const bad = vi.fn(async () => new Response("no", { status: 500 }));
    await expect(protectForm(makeForm(), { tokenUrl: "/t", fetch: bad as unknown as typeof fetch })).rejects.toThrow(/HTTP 500/);
    const empty = vi.fn(async () => Response.json({}));
    await expect(protectForm(makeForm(), { tokenUrl: "/t", fetch: empty as unknown as typeof fetch })).rejects.toThrow(/no `token`/);
  });
});
