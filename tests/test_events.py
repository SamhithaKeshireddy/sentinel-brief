"""Unit tests for upcoming cybersecurity webinar HTML parsing."""

from datetime import date

from sentinel_brief.events import parse_snyk_upcoming_webinars


def test_parse_snyk_upcoming_webinars_filters_past_and_non_webinar_events():
    sample_html = """
    <div>
      <a href="/webinar-future">
        <span>Virtual</span><span>Webinar</span>
        <span>When AI Agents Ship Faster Than Security Can Review</span>
        <span>Dec 17, 2026</span><span>Americas</span>
      </a>
      <a href="/party">
        <span>In-person</span><span>Meetup</span>
        <span>Holiday Party</span>
        <span>Dec 10, 2026</span><span>Americas</span>
      </a>
      <a href="/webinar-past">
        <span>Virtual</span><span>Webinar</span>
        <span>Old Webinar</span>
        <span>Nov 01, 2026</span><span>Americas</span>
      </a>
    </div>
    """
    events = parse_snyk_upcoming_webinars(
        sample_html,
        base_url="https://snyk.io/events/",
        today=date(2026, 12, 7),
    )
    assert len(events) == 1
    assert events[0].title == "When AI Agents Ship Faster Than Security Can Review"
    assert events[0].date_str == "Dec 17, 2026"
    assert events[0].url == "https://snyk.io/webinar-future"
