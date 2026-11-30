"""Versioned HTTP contract. Kept identical to ai-service/service/contract.py.

The services deliberately share no database or runtime imports. Contract tests
compare both JSON schemas to catch drift across their independent environments.
"""

import ast
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Text = Annotated[str, Field(min_length=1, max_length=3000)]
ShortText = Annotated[str, Field(min_length=1, max_length=300)]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceLine(Contract):
    number: int = Field(ge=1)
    text: str = Field(max_length=500)


class Snippet(Contract):
    file: str = Field(min_length=1, max_length=1000)
    lines: list[SourceLine] = Field(min_length=1, max_length=25)


class Location(Contract):
    file: str = Field(min_length=1, max_length=1000)
    line: int = Field(ge=1)
    explanation: Text


class ReviewRequest(Contract):
    protocol_version: Literal["1"] = "1"
    source_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    finding_id: str = Field(min_length=1, max_length=200)
    title: ShortText
    rule: ShortText
    severity: Literal["high", "medium", "low"]
    summary: Text
    impact: Text
    limitations: list[Text] = Field(max_length=12)
    evidence: list[Location] = Field(min_length=1, max_length=16)
    snippets: list[Snippet] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def bound_payload(self):
        if len(self.model_dump_json()) > 40000:
            raise ValueError("AI context is too large")
        return self


class Suggestion(Location):
    title: ShortText
    steps: list[Text] = Field(min_length=1, max_length=5)
    illustrative_code: str = Field(max_length=4000)


class ReviewContent(Contract):
    summary: str = Field(min_length=1, max_length=600)
    assessment: Literal["likely_issue", "needs_context", "likely_intentional"]
    explanation: Text
    walkthrough: list[Location] = Field(min_length=1, max_length=8)
    risk: str = Field(
        min_length=25,
        max_length=3000,
        description="Explain the conditional impact in a full sentence, not a severity label.",
    )
    suggestions: list[Suggestion] = Field(min_length=1, max_length=3)
    verification_steps: list[Text] = Field(min_length=1, max_length=6)
    limitations: list[Text] = Field(min_length=1, max_length=8)


class ReviewResponse(Contract):
    protocol_version: Literal["1"] = "1"
    prompt_version: Literal["guardian-review-v1"] = "guardian-review-v1"
    model: ShortText
    provider: Literal["gemini", "ollama"] = "ollama"
    content: ReviewContent
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)


def validate_references(review: ReviewContent, context: ReviewRequest):
    allowed = {
        (snippet.file, line.number)
        for snippet in context.snippets
        for line in snippet.lines
    }
    for reference in [*review.walkthrough, *review.suggestions]:
        if (reference.file, reference.line) not in allowed:
            raise ValueError("AI cited a location outside the provided source excerpts")
    for suggestion in review.suggestions:
        if not suggestion.illustrative_code.strip():
            continue
        try:
            tree = ast.parse(suggestion.illustrative_code)
        except SyntaxError:
            raise ValueError(
                "Illustrative code must be Python without Markdown fences; use an empty string when context is insufficient."
            ) from None
        for node in ast.walk(tree):
            if (
                not isinstance(node, ast.Call)
                or not isinstance(node.func, ast.Attribute)
                or node.func.attr != "decode"
                or not isinstance(node.func.value, ast.Name)
                or node.func.value.id != "jwt"
            ):
                continue
            keywords = {k.arg: k.value for k in node.keywords}
            if (
                len(node.args) < 2 and "key" not in keywords
            ) or "algorithms" not in keywords:
                raise ValueError(
                    "JWT decode examples require a trusted key and explicit algorithm allowlist. Omit code if these are unknown."
                )
            options = keywords.get("options")
            if isinstance(options, ast.Dict) and any(
                isinstance(k, ast.Constant)
                and k.value == "verify_signature"
                and isinstance(v, ast.Constant)
                and v.value is False
                for k, v in zip(options.keys, options.values)
            ):
                raise ValueError(
                    "Suggested JWT code must not disable signature verification."
                )
    return review
