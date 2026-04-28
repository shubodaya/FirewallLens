import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import AuditInputPage from "./AuditInputPage";

vi.mock("../api", async () => {
  const actual = await vi.importActual<typeof import("../api")>("../api");
  return {
    ...actual,
    analyseRules: vi.fn()
  };
});

describe("AuditInputPage", () => {
  it("renders the audit input workflow", () => {
    render(
      <MemoryRouter>
        <AuditInputPage />
      </MemoryRouter>
    );

    expect(screen.getByRole("heading", { name: /FirewallLens/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/Audit title/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Analyse Rules/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Audit History/i })).toBeInTheDocument();
  });
});
