"""Put questions to the sample's host agent without its web page. Run from its host_agent directory."""

import asyncio
import sys

sys.path.insert(0, ".")
from google.adk.runners import InMemoryRunner  # noqa: E402
from google.genai import types  # noqa: E402
from routing_agent import root_agent  # noqa: E402


async def main() -> None:
    runner = InMemoryRunner(agent=root_agent, app_name="accept")
    for q in sys.argv[1:]:
        s = await runner.session_service.create_session(app_name="accept", user_id="u")
        print(f"QUESTION {q}")
        try:
            async for e in runner.run_async(user_id="u", session_id=s.id,
                                            new_message=types.Content(role="user", parts=[types.Part(text=q)])):
                if e.is_final_response() and e.content and e.content.parts:
                    print("ANSWER", " ".join((e.content.parts[0].text or "").split())[:300])
        except Exception as exc:
            print(f"FAILED {type(exc).__name__}: {str(exc)[:200]}")


asyncio.run(main())
