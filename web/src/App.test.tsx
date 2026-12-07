import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "./App";

describe("App placeholder", () => {
  it("renders the triage heading", () => {
    render(<App />);
    expect(screen.getByText("IDS Alert Triage")).toBeInTheDocument();
  });
});
