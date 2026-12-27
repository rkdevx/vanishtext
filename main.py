"""VanishText API.

Author: Radhakrishan
"""
import os, re, secrets, hmac
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from redis.asyncio import Redis

# Upstash (Vercel) provides a rediss:// URL; set it as REDIS_URL or
# UPSTASH_REDIS_URL in the Vercel project environment variables.
REDIS_URL = os.getenv('REDIS_URL') or os.getenv('UPSTASH_REDIS_URL') or 'redis://localhost:6379/0'
r = Redis.from_url(REDIS_URL, decode_responses=True)
app = FastAPI(title='VanishText API', version='0.1.0')
app.add_middleware(CORSMiddleware, allow_origins=os.getenv('CORS_ORIGINS', 'http://localhost:8000').split(','), allow_methods=['GET','POST'], allow_headers=['content-type'])

CREATE_LUA = """
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], 'ciphertext', ARGV[1], 'iv', ARGV[2], 'verifier', ARGV[3], 'created_at', ARGV[4])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[5]))
return 1
"""
RATE_LUA = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) end
return {count, redis.call('TTL', KEYS[1])}
"""
# Per-IP fixed-window limits (requests per minute), env-tunable.
RATE_LIMITS = {
    'create': int(os.getenv('RATE_LIMIT_CREATE_PER_MIN', '10')),
    'read': int(os.getenv('RATE_LIMIT_READ_PER_MIN', '30')),
    'claim': int(os.getenv('RATE_LIMIT_CLAIM_PER_MIN', '30')),
}
TRUST_PROXY = os.getenv('TRUST_PROXY', '').lower() in ('1', 'true', 'yes')

def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        forwarded = request.headers.get('x-forwarded-for', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
    return request.client.host if request.client else 'unknown'

async def rate_limit(request: Request, bucket: str) -> None:
    limit = RATE_LIMITS[bucket]
    if limit <= 0:
        return
    key = f'ratelimit:{bucket}:{client_ip(request)}'
    count, ttl = await r.eval(RATE_LUA, 1, key, 60)
    if count > limit:
        raise HTTPException(429, 'Too many requests. Please wait a minute and try again.',
                            headers={'Retry-After': str(max(int(ttl), 1))})

CLAIM_LUA = """
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
local stored = redis.call('HGET', KEYS[1], 'verifier')
if not stored or stored ~= ARGV[1] then return -1 end
redis.call('DEL', KEYS[1])
return 1
"""

class CreateSecret(BaseModel):
    secret_id: str = Field(pattern=r'^[a-f0-9]{32}$')
    ciphertext: str = Field(min_length=1, max_length=200000)
    iv: str = Field(min_length=12, max_length=64)
    verifier: str = Field(pattern=r'^[a-f0-9]{64}$')
    expires_in: int = Field(ge=60, le=604800)

class ClaimSecret(BaseModel):
    verifier: str = Field(pattern=r'^[a-f0-9]{64}$')

@app.get('/health')
async def health():
    await r.ping()
    return {'status':'ok'}

@app.post('/api/secrets', status_code=201)
async def create_secret(body: CreateSecret, request: Request):
    await rate_limit(request, 'create')
    key = f'secret:{body.secret_id}'
    created = datetime.now(timezone.utc).isoformat()
    result = await r.eval(CREATE_LUA, 1, key, body.ciphertext, body.iv, body.verifier, created, body.expires_in)
    if result == 0:
        raise HTTPException(409, 'Could not create secret. Please try again.')
    return {'id': body.secret_id, 'expires_in': body.expires_in}

@app.get('/api/secrets/{secret_id}')
async def get_secret(secret_id: str, request: Request):
    await rate_limit(request, 'read')
    if not re.fullmatch(r'[a-f0-9]{32}', secret_id):
        raise HTTPException(404, 'Secret not found or already viewed.')
    data = await r.hgetall(f'secret:{secret_id}')
    if not data:
        raise HTTPException(404, 'Secret not found or already viewed.')
    # Deliberately do not return the verifier.
    return {'ciphertext': data['ciphertext'], 'iv': data['iv']}

@app.post('/api/secrets/{secret_id}/claim')
async def claim_secret(secret_id: str, body: ClaimSecret, request: Request):
    await rate_limit(request, 'claim')
    if not re.fullmatch(r'[a-f0-9]{32}', secret_id):
        raise HTTPException(404, 'Secret not found or already viewed.')
    result = await r.eval(CLAIM_LUA, 1, f'secret:{secret_id}', body.verifier)
    if result == -1:
        raise HTTPException(403, 'Unable to verify this secret link.')
    if result == 0:
        raise HTTPException(410, 'This secret has expired or was already viewed.')
    return {'claimed': True}
