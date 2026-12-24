import { PhishingPage } from './PhishingPage';

export function ThreatDetectionPage({ initialSubTab = 'phishing' }: { initialSubTab?: 'phishing' | 'url' }) {
  return <PhishingPage key={initialSubTab} initialSubmissionType={initialSubTab === 'url' ? 'url' : 'email'} />;
}
