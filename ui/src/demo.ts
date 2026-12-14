import { Activity, ScanSearch, ClipboardCheck } from "lucide-react"

export const guide = {
  repo: "b3-incident-warroom",
  title: "Incident War Room",
  summary: "Trace a service outage from the first failure to recovery.",
  action: "Open the dashboard",
  steps: [
    { icon: Activity, title: "Check a service", text: "Open a past incident or choose Watch service to check a URL you control." },
    { icon: ScanSearch, title: "Trace a failure", text: "Select a check to compare the expected response with what the service returned." },
    { icon: ClipboardCheck, title: "Confirm recovery", text: "Review the next checks before closing an incident with a resolution note." },
  ],
}
