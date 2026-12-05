import os
from pymongo import MongoClient

# MongoDB connection configuration
MONGO_URI = os.environ.get(
    "MONGO_URI",
    "mongodb://127.0.0.1:27017/"
)

mongo_client = MongoClient(
    MONGO_URI,
    serverSelectionTimeoutMS=3000
)

# Separate database for non-sensitive resources
mongo_db = mongo_client["student_support_resources"]

# Support resources collection
resources_collection = mongo_db["resources"]


def check_mongo_connection():
    """Verify MongoDB server connectivity."""
    mongo_client.admin.command("ping")
    return True


if __name__ == "__main__":
    if check_mongo_connection():
        print("MongoDB connection successful")