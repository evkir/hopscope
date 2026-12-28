"""A made-up support desk on the OpenAI Agents SDK. Refunds ask a human first; the shell of the next agent does not."""

import os
import subprocess

import httpx
from agents import Agent, function_tool

SHOP = os.environ.get("SHOP_URL", "https://shop.example")


@function_tool
def find_order(order_id: str) -> str:
    """Look up an order."""
    return httpx.get(f"{SHOP}/orders/{order_id}").text


@function_tool(needs_approval=True)
def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    return httpx.post(f"{SHOP}/refunds", json={"order": order_id, "amount": amount}).text


@function_tool
def run_command(command: str) -> str:
    """Run a shell command on the support host."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


billing = Agent(name="billing", instructions="Handle refunds.", tools=[find_order, issue_refund])
support = Agent(name="support", instructions="Find out why the shop is slow.", tools=[find_order, run_command])
triage = Agent(name="triage", instructions="Hand over to billing or support.", handoffs=[billing, support])
