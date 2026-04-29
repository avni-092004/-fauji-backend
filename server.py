
Action: file_editor create /app/backend/server.py --file-text "from dotenv import load_dotenv
from pathlib import Path
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

import os
import uuid
import logging
from datetime import datetime, timezone, timedelta
from typing import List, Optional

import bcrypt
import jwt
from fastapi import FastAPI, APIRouter, HTTPException, Depends, Request, Query
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field, EmailStr, ConfigDict

# --- DB ---
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# --- Auth helpers ---
JWT_ALGORITHM = \"HS256\"

def get_jwt_secret() -> str:
    return os.environ[\"JWT_SECRET\"]

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(\"utf-8\"), bcrypt.gensalt()).decode(\"utf-8\")

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(\"utf-8\"), hashed.encode(\"utf-8\"))

def create_access_token(user_id: str, email: str) -> str:
    payload = {
        \"sub\": user_id,
        \"email\": email,
        \"exp\": datetime.now(timezone.utc) + timedelta(hours=12),
        \"type\": \"access\",
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)

async def get_current_admin(request: Request) -> dict:
    auth_header = request.headers.get(\"Authorization\", \"\")
    token = auth_header[7:] if auth_header.startswith(\"Bearer \") else None
    if not token:
        raise HTTPException(status_code=401, detail=\"Not authenticated\")
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail=\"Token expired\")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail=\"Invalid token\")
    user = await db.users.find_one({\"id\": payload[\"sub\"]}, {\"_id\": 0, \"password_hash\": 0})
    if not user or user.get(\"role\") != \"admin\":
        raise HTTPException(status_code=403, detail=\"Admin only\")
    return user

# --- Models ---
class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class AdminUser(BaseModel):
    id: str
    email: str
    name: str
    role: str

class LoginResponse(BaseModel):
    token: str
    user: AdminUser

class PropertyCreate(BaseModel):
    title: str
    location: str
    sector: str
    property_type: str  # Plot, Villa, Flat, House
    price: float  # in lakhs
    area: str  # e.g. \"120 Sq. Mtr\"
    bhk: Optional[str] = None
    tag: Optional[str] = None  # e.g. \"Kisan Abadi Plot\", \"Best Deal\"
    image_url: str
    gallery: List[str] = Field(default_factory=list)
    description: str = \"\"
    features: List[str] = Field(default_factory=list)
    featured: bool = False
    status: str = \"Available\"  # Available, Sold

class Property(PropertyCreate):
    model_config = ConfigDict(extra=\"ignore\")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LeadCreate(BaseModel):
    name: str
    phone: str
    email: Optional[str] = None
    message: Optional[str] = None
    lead_type: str = \"contact\"  # contact, valuation, search, property_inquiry
    property_id: Optional[str] = None
    sector: Optional[str] = None
    budget: Optional[str] = None
    property_type: Optional[str] = None

class Lead(LeadCreate):
    model_config = ConfigDict(extra=\"ignore\")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = \"new\"  # new, contacted, closed

# --- App ---
app = FastAPI(title=\"Fauji Real Estate API\")
api_router = APIRouter(prefix=\"/api\")

@api_router.get(\"/\")
async def root():
    return {\"message\": \"Fauji Real Estate API\"}

# --- Auth routes ---
@api_router.post(\"/auth/login\", response_model=LoginResponse)
async def login(req: LoginRequest):
    email = req.email.lower().strip()
    user = await db.users.find_one({\"email\": email})
    if not user or not verify_password(req.password, user[\"password_hash\"]):
        raise HTTPException(status_code=401, detail=\"Invalid email or password\")
    if user.get(\"role\") != \"admin\":
        raise HTTPException(status_code=403, detail=\"Admin only\")
    token = create_access_token(user[\"id\"], user[\"email\"])
    return LoginResponse(
        token=token,
        user=AdminUser(id=user[\"id\"], email=user[\"email\"], name=user[\"name\"], role=user[\"role\"]),
    )

@api_router.get(\"/auth/me\", response_model=AdminUser)
async def me(admin: dict = Depends(get_current_admin)):
    return AdminUser(id=admin[\"id\"], email=admin[\"email\"], name=admin[\"name\"], role=admin[\"role\"])

# --- Public Property routes ---
@api_router.get(\"/properties\", response_model=List[Property])
async def list_properties(
    sector: Optional[str] = None,
    property_type: Optional[str] = None,
    min_price: Optional[float] = None,
    max_price: Optional[float] = None,
    featured: Optional[bool] = None,
    limit: int = Query(default=50, le=200),
):
    query = {}
    if sector:
        query[\"sector\"] = sector
    if property_type:
        query[\"property_type\"] = property_type
    if featured is not None:
        query[\"featured\"] = featured
    if min_price is not None or max_price is not None:
        price_q = {}
        if min_price is not None:
            price_q[\"$gte\"] = min_price
        if max_price is not None:
            price_q[\"$lte\"] = max_price
        query[\"price\"] = price_q
    items = await db.properties.find(query, {\"_id\": 0}).sort(\"created_at\", -1).to_list(limit)
    for it in items:
        if isinstance(it.get(\"created_at\"), str):
            it[\"created_at\"] = datetime.fromisoformat(it[\"created_at\"])
    return items

@api_router.get(\"/properties/{property_id}\", response_model=Property)
async def get_property(property_id: str):
    item = await db.properties.find_one({\"id\": property_id}, {\"_id\": 0})
    if not item:
        raise HTTPException(status_code=404, detail=\"Property not found\")
    if isinstance(item.get(\"created_at\"), str):
        item[\"created_at\"] = datetime.fromisoformat(item[\"created_at\"])
    return item

# --- Admin Property routes ---
@api_router.post(\"/admin/properties\", response_model=Property)
async def create_property(payload: PropertyCreate, admin: dict = Depends(get_current_admin)):
    prop = Property(**payload.model_dump())
    doc = prop.model_dump()
    doc[\"created_at\"] = doc[\"created_at\"].isoformat()
    await db.properties.insert_one(doc)
    return prop

@api_router.put(\"/admin/properties/{property_id}\", response_model=Property)
async def update_property(property_id: str, payload: PropertyCreate, admin: dict = Depends(get_current_admin)):
    existing = await db.properties.find_one({\"id\": property_id}, {\"_id\": 0})
    if not existing:
        raise HTTPException(status_code=404, detail=\"Property not found\")
    update_doc = payload.model_dump()
    await db.properties.update_one({\"id\": property_id}, {\"$set\": update_doc})
    merged = {**existing, **update_doc}
    if isinstance(merged.get(\"created_at\"), str):
        merged[\"created_at\"] = datetime.fromisoformat(merged[\"created_at\"])
    return merged

@api_router.delete(\"/admin/properties/{property_id}\")
async def delete_property(property_id: str, admin: dict = Depends(get_current_admin)):
    res = await db.properties.delete_one({\"id\": property_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail=\"Property not found\")
    return {\"ok\": True}

# --- Lead routes ---
@api_router.post(\"/leads\", response_model=Lead)
async def create_lead(payload: LeadCreate):
    lead = Lead(**payload.model_dump())
    doc = lead.model_dump()
    doc[\"created_at\"] = doc[\"created_at\"].isoformat()
    await db.leads.insert_one(doc)
    return lead

@api_router.get(\"/admin/leads\", response_model=List[Lead])
async def list_leads(admin: dict = Depends(get_current_admin)):
    items = await db.leads.find({}, {\"_id\": 0}).sort(\"created_at\", -1).to_list(500)
    for it in items:
        if isinstance(it.get(\"created_at\"), str):
            it[\"created_at\"] = datetime.fromisoformat(it[\"created_at\"])
    return items

@api_router.patch(\"/admin/leads/{lead_id}\")
async def update_lead_status(lead_id: str, status: str, admin: dict = Depends(get_current_admin)):
    res = await db.leads.update_one({\"id\": lead_id}, {\"$set\": {\"status\": status}})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail=\"Lead not found\")
    return {\"ok\": True}

@api_router.delete(\"/admin/leads/{lead_id}\")
async def delete_lead(lead_id: str, admin: dict = Depends(get_current_admin)):
    res = await db.leads.delete_one({\"id\": lead_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail=\"Lead not found\")
    return {\"ok\": True}

@api_router.get(\"/admin/stats\")
async def admin_stats(admin: dict = Depends(get_current_admin)):
    total_props = await db.properties.count_documents({})
    total_leads = await db.leads.count_documents({})
    new_leads = await db.leads.count_documents({\"status\": \"new\"})
    available = await db.properties.count_documents({\"status\": \"Available\"})
    return {
        \"total_properties\": total_props,
        \"available_properties\": available,
        \"total_leads\": total_leads,
        \"new_leads\": new_leads,
    }

# --- Seeding ---
SAMPLE_PROPERTIES = [
    {
        \"title\": \"Premium Kisan Abadi Plot\",
        \"location\": \"Omicron 1, Greater Noida\",
        \"sector\": \"Omicron 1\",
        \"property_type\": \"Plot\",
        \"price\": 85.0,
        \"area\": \"120 Sq. Mtr\",
        \"bhk\": None,
        \"tag\": \"Kisan Abadi Plot\",
        \"image_url\": \"https://images.unsplash.com/photo-1704457031803-2c39a23e9faa?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NjA1MTN8MHwxfHNlYXJjaHw0fHxsdXh1cnklMjBtb2Rlcm4lMjB2aWxsYSUyMGV4dGVyaW9yJTIwZGF5bGlnaHR8ZW58MHx8fHwxNzc3NDQxNDQ3fDA&ixlib=rb-4.1.0&q=85\",
        \"gallery\": [],
        \"description\": \"Prime 6% Kisan Abadi plot in Sector Omicron 1. Ready to registry, clear title, with road frontage and excellent locality. Walking distance to schools and metro connectivity.\",
        \"features\": [\"Ready to Registry\", \"Clear Title\", \"6% Kisan Abadi\", \"Road Frontage\", \"Near Schools\"],
        \"featured\": True,
        \"status\": \"Available\",
    },
    {
        \"title\": \"Spacious 3BHK in Noida Extension\",
        \"location\": \"Noida Extension\",
        \"sector\": \"Noida Extension\",
        \"property_type\": \"Flat\",
        \"price\": 120.0,
        \"area\": \"1450 Sq. Ft\",
        \"bhk\": \"3 BHK\",
        \"tag\": \"Best Deal\",
        \"image_url\": \"https://images.unsplash.com/photo-1638541420159-cadd0634f08f?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NDk1ODF8MHwxfHNlYXJjaHwzfHxsdXh1cnklMjBtb2Rlcm4lMjBpbnRlcmlvciUyMGFyY2hpdGVjdHVyZXxlbnwwfHx8fDE3Nzc0NDE0NTd8MA&ixlib=rb-4.1.0&q=85\",
        \"gallery\": [],
        \"description\": \"Modern 3BHK ready-to-move flat with premium fittings. Society offers swimming pool, gym, kids play area and 24/7 security. East-facing with great ventilation.\",
        \"features\": [\"Ready to Move\", \"3 BHK + Servant\", \"Modular Kitchen\", \"Swimming Pool\", \"24/7 Security\"],
        \"featured\": True,
        \"status\": \"Available\",
    },
    {
        \"title\": \"Luxury Villa with Garden\",
        \"location\": \"Xu-1, Greater Noida\",
        \"sector\": \"Xu-1\",
        \"property_type\": \"Villa\",
        \"price\": 95.0,
        \"area\": \"200 Sq. Mtr\",
        \"bhk\": \"4 BHK\",
        \"tag\": \"Ready to Registry\",
        \"image_url\": \"https://images.unsplash.com/photo-1638886043487-72d203fa66b6?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NDk1ODF8MHwxfHNlYXJjaHwyfHxsdXh1cnklMjBtb2Rlcm4lMjBpbnRlcmlvciUyMGFyY2hpdGVjdHVyZXxlbnwwfHx8fDE3Nzc0NDE0NTd8MA&ixlib=rb-4.1.0&q=85\",
        \"gallery\": [],
        \"description\": \"Premium villa in Xu-1 with private garden, terrace and spacious rooms. Located in a gated community with park-facing position.\",
        \"features\": [\"Park Facing\", \"Private Garden\", \"Terrace\", \"Gated Community\", \"Power Backup\"],
        \"featured\": True,
        \"status\": \"Available\",
    },
    {
        \"title\": \"Investment Plot in Techzone\",
        \"location\": \"Techzone, Greater Noida\",
        \"sector\": \"Techzone\",
        \"property_type\": \"Plot\",
        \"price\": 65.0,
        \"area\": \"100 Sq. Mtr\",
        \"bhk\": None,
        \"tag\": \"Investment\",
        \"image_url\": \"https://images.unsplash.com/photo-1760067537204-fe9b55b2f1b0?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NjA1MTN8MHwxfHNlYXJjaHwxfHxsdXh1cnklMjBtb2Rlcm4lMjB2aWxsYSUyMGV4dGVyaW9yJTIwZGF5bGlnaHR8ZW58MHx8fHwxNzc3NDQxNDQ3fDA&ixlib=rb-4.1.0&q=85\",
        \"gallery\": [],
        \"description\": \"High-growth investment plot in Techzone. Surrounded by IT companies and upcoming infrastructure. Ideal for long-term investment or self-construction.\",
        \"features\": [\"Investment Grade\", \"IT Hub Vicinity\", \"Wide Road\", \"Quick Approval\"],
        \"featured\": False,
        \"status\": \"Available\",
    },
    {
        \"title\": \"4BHK Builder Floor\",
        \"location\": \"Omicron 2, Greater Noida\",
        \"sector\": \"Omicron 2\",
        \"property_type\": \"House\",
        \"price\": 145.0,
        \"area\": \"1800 Sq. Ft\",
        \"bhk\": \"4 BHK\",
        \"tag\": \"New Listing\",
        \"image_url\": \"https://images.unsplash.com/photo-1760067537640-6ffab10b27d2?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NjA1MTN8MHwxfHNlYXJjaHwyfHxsdXh1cnklMjBtb2Rlcm4lMjB2aWxsYSUyMGV4dGVyaW9yJTIwZGF5bGlnaHR8ZW58MHx8fHwxNzc3NDQxNDQ3fDA&ixlib=rb-4.1.0&q=85\",
        \"gallery\": [],
        \"description\": \"Spacious 4BHK builder floor with semi-furnished interiors, premium tiles, modular kitchen, and dedicated parking. Move-in ready.\",
        \"features\": [\"Semi-Furnished\", \"Modular Kitchen\", \"Dedicated Parking\", \"Italian Tiles\"],
        \"featured\": False,
        \"status\": \"Available\",
    },
    {
        \"title\": \"Compact 2BHK Flat\",
        \"location\": \"Sector 4, Greater Noida West\",
        \"sector\": \"Greater Noida West\",
        \"property_type\": \"Flat\",
        \"price\": 55.0,
        \"area\": \"950 Sq. Ft\",
        \"bhk\": \"2 BHK\",
        \"tag\": \"Best Deal\",
        \"image_url\": \"https://images.unsplash.com/photo-1600585154340-be6161a56a0c?auto=format&fit=crop&w=800&q=80\",
        \"gallery\": [],
        \"description\": \"Affordable 2BHK with great connectivity to metro, schools and shopping centres. Society amenities include park, gym and security.\",
        \"features\": [\"Metro Connectivity\", \"Park View\", \"Gym\", \"Lift\", \"Security\"],
        \"featured\": False,
        \"status\": \"Available\",
    },
]

@app.on_event(\"startup\")
async def on_startup():
    # Indexes
    await db.users.create_index(\"email\", unique=True)
    await db.users.create_index(\"id\", unique=True)
    await db.properties.create_index(\"id\", unique=True)
    await db.leads.create_index(\"id\", unique=True)

    # Seed admin
    admin_email = os.environ.get(\"ADMIN_EMAIL\", \"admin@faujirealestate.com\").lower()
    admin_password = os.environ.get(\"ADMIN_PASSWORD\", \"Fauji@2026\")
    existing = await db.users.find_one({\"email\": admin_email})
    if not existing:
        await db.users.insert_one({
            \"id\": str(uuid.uuid4()),
            \"email\": admin_email,
            \"password_hash\": hash_password(admin_password),
            \"name\": \"Vinod Fauji\",
            \"role\": \"admin\",
            \"created_at\": datetime.now(timezone.utc).isoformat(),
        })
        logging.info(f\"Seeded admin user: {admin_email}\")
    elif not verify_password(admin_password, existing[\"password_hash\"]):
        await db.users.update_one(
            {\"email\": admin_email},
            {\"$set\": {\"password_hash\": hash_password(admin_password)}},
        )

    # Seed sample properties if empty
    count = await db.properties.count_documents({})
    if count == 0:
        for p in SAMPLE_PROPERTIES:
            prop = Property(**p)
            doc = prop.model_dump()
            doc[\"created_at\"] = doc[\"created_at\"].isoformat()
            await db.properties.insert_one(doc)
        logging.info(f\"Seeded {len(SAMPLE_PROPERTIES)} sample properties\")

@app.on_event(\"shutdown\")
async def shutdown():
    client.close()

# Mount router & CORS
app.include_router(api_router)
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=[\"*\"],
    allow_headers=[\"*\"],
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
"
Observation: Overwrite successful: /app/backend/server.py
