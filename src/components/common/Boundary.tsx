import { Component, type ReactNode } from "react";
import { Button, Empty } from "@/components/common/controls";
import { useUi } from "@/stores/ui";

/** Keeps a failure inside one view from taking down the window. */
export class Boundary extends Component<{ children: ReactNode; resetKey: string }, { message: string | null }> {
  override state = { message: null as string | null };
  static getDerivedStateFromError(e: unknown) {
    return { message: e instanceof Error ? e.message : String(e) };
  }
  override componentDidCatch(e: unknown) {
    useUi.getState().log("error", `A view failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  override componentDidUpdate(before: { resetKey: string }) {
    if (before.resetKey !== this.props.resetKey && this.state.message !== null) this.setState({ message: null });
  }
  override render() {
    if (this.state.message === null) return this.props.children;
    return <Empty title="This view stopped working" action={<Button onClick={() => this.setState({ message: null })}>Try again</Button>}>{this.state.message}. Your notes and reviews are saved.</Empty>;
  }
}
