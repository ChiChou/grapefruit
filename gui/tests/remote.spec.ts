import { expect, test } from "@playwright/test";
import { rootCertificates } from "node:tls";

test("remote device security fields stay in the PUT body and clear after submission or cancellation", async ({ page }) => {
  await page.route("**/socket.io/**", (route) => route.abort());
  await page.route("**/api/devices", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/devices/remote/**", (route) => route.fulfill({ status: 204 }));
  await page.goto("/");
  const add = page.getByRole("button", { name: "Add device", exact: true });
  await add.click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Host or IP address").fill("phone.example:27042");
  await dialog.getByLabel("Frida origin").fill("https://client.example");
  await dialog.getByLabel("Access token").fill("fixture-token");
  await dialog.getByLabel("Public TLS certificate").setInputFiles({
    name: "public.pem",
    mimeType: "application/x-pem-file",
    buffer: Buffer.from(rootCertificates[0]),
  });
  const request = page.waitForRequest("**/api/devices/remote/**");
  await dialog.getByRole("button", { name: "Confirm" }).click();
  const sent = await request;
  expect(sent.method()).toBe("PUT");
  expect(new URL(sent.url()).pathname).toBe("/api/devices/remote/phone.example%3A27042");
  expect(new URL(sent.url()).search).toBe("");
  expect(sent.postDataJSON()).toEqual({
    certificate: rootCertificates[0].trim(),
    origin: "https://client.example",
    token: "fixture-token",
  });
  await expect(dialog).toBeHidden();
  await add.click();
  await expect(dialog.getByLabel("Access token")).toHaveValue("");
  await expect(dialog.getByLabel("Public TLS certificate")).toHaveValue("");

  await dialog.getByLabel("Host or IP address").fill("phone.example:27042");
  await dialog.getByLabel("Access token").fill("discard-me");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await add.click();
  await expect(dialog.getByLabel("Host or IP address")).toHaveValue("");
  await expect(dialog.getByLabel("Access token")).toHaveValue("");
});
