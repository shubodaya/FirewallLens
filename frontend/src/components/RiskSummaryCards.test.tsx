import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import RiskSummaryCards from "./RiskSummaryCards";

describe("RiskSummaryCards", () => {
  it("renders result summary metrics", () => {
    render(
      <RiskSummaryCards
        audit={{
          total_rules: 12,
          total_findings: 7,
          critical_count: 2,
          high_count: 3,
          average_risk_score: 66.4
        }}
      />
    );

    expect(screen.getByText("Total rules")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("66.4")).toBeInTheDocument();
  });
});
