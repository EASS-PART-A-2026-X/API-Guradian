import hmac
import os
from contextlib import asynccontextmanager
from typing import Annotated

import anyio
import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from google.genai.errors import APIError
from openai import OpenAIError
from pydantic_ai import UsageLimits
from pydantic_ai.exceptions import AgentRunError, ModelHTTPError, UserError

from service.agent import (
    create_agent,
    create_client,
    gemini_key,
    model_name,
    provider_name,
)
from service.contract import ReviewRequest, ReviewResponse, validate_references


def authenticate(authorization: Annotated[str | None, Header()] = None):
    token = os.getenv("AI_SERVICE_TOKEN", "")
    if len(token) < 32:
        raise HTTPException(503, "AI service token is not configured")
    if not hmac.compare_digest(authorization or "", "Bearer " + token):
        raise HTTPException(401, "Invalid service credentials")


@asynccontextmanager
async def lifespan(app):
    client = create_client()
    app.state.agent = create_agent(client)
    app.state.busy = False
    try:
        yield
    finally:
        if provider_name() == "gemini":
            await app.state.agent.model.client.aio.aclose()
            await client.aclose()
        else:
            await client.close()


app = FastAPI(title="API Guardian · AI review", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, error):
    # Do not reflect uploaded source or internal service headers into logs/errors.
    return JSONResponse(
        status_code=422, content={"detail": "Invalid AI review contract"}
    )


@app.get("/health")
def health():
    return {"status": "ok", "provider": provider_name(), "model": model_name()}


@app.get("/ready", dependencies=[Depends(authenticate)])
async def ready(request: Request):
    if provider_name() == "gemini":
        detail = {"provider": "gemini", "model": model_name()}
        if not gemini_key():
            return {
                **detail,
                "ready": False,
                "detail": "Set GEMINI_API_KEY in the root .env and restart the AI service.",
            }
        try:
            with anyio.fail_after(3):
                await request.app.state.agent.model.client.aio.models.get(
                    model=model_name()
                )
            return {**detail, "ready": True}
        except (TimeoutError, httpx.HTTPError, ValueError, APIError):
            return {
                **detail,
                "ready": False,
                "detail": "Gemini key or model could not be verified. Check the key, model access and network connection.",
            }
    base = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/")
    try:
        async with httpx.AsyncClient(
            timeout=3, trust_env=False, follow_redirects=False
        ) as client:
            response = await client.get(base + "/models")
            response.raise_for_status()
            available = {item["id"] for item in response.json()["data"]}
        expected = model_name()
        if expected not in available and (
            ":" in expected or expected + ":latest" not in available
        ):
            raise HTTPException(
                503, "Local model is not installed; pull the configured Ollama model"
            )
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        raise HTTPException(
            503, "Ollama is unavailable; start the local model server"
        ) from None
    return {"ready": True, "provider": "ollama", "model": model_name()}


@app.post(
    "/review", response_model=ReviewResponse, dependencies=[Depends(authenticate)]
)
async def review(request: Request):
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > 45000:
            raise HTTPException(413, "AI context exceeds the request limit")
    try:
        context = ReviewRequest.model_validate_json(data)
    except (ValueError, TypeError):
        raise HTTPException(422, "Invalid AI review contract") from None
    if request.app.state.busy:
        raise HTTPException(
            429, "Local AI is busy; try again when the current review finishes"
        )
    request.app.state.busy = True
    try:
        if provider_name() == "gemini" and not gemini_key():
            raise HTTPException(503, "Gemini API key is not configured")
        with anyio.fail_after(170):
            result = await request.app.state.agent.run(
                context.model_dump_json(),
                deps=context,
                usage_limits=UsageLimits(request_limit=2),
            )
        content = validate_references(result.output, context)
        usage = result.usage
        return ReviewResponse(
            model=model_name(),
            provider=provider_name(),
            content=content,
            input_tokens=usage.input_tokens or 0,
            output_tokens=usage.output_tokens or 0,
        )
    except TimeoutError:
        raise HTTPException(504, "AI review timed out") from None
    except HTTPException:
        raise
    except ModelHTTPError as error:
        if error.status_code == 429:
            raise HTTPException(
                429,
                "Gemini quota is exhausted or rate limited. Retry later; check your free-tier quota in Google AI Studio.",
            ) from None
        raise HTTPException(
            502,
            "The AI provider could not complete this review. Check credentials and model access.",
        ) from None
    except (
        AgentRunError,
        UserError,
        OpenAIError,
        ValueError,
        TypeError,
        httpx.HTTPError,
        APIError,
    ):
        raise HTTPException(
            502, "The AI provider failed to produce a valid source-linked review"
        ) from None
    finally:
        request.app.state.busy = False
