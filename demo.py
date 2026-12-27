from pymongo import MongoClient
import time

client = MongoClient("mongodb://localhost:27017/")
db = client["demo_db"]
collection = db["students"]

# No dropping or reinserting here!
# Your existing data stays safe

# Query WITHOUT index
start = time.time()
collection.find_one({"roll": 49999})
end = time.time()
print("Time without index:", end - start)

# Create index
collection.create_index("roll")
print("Index created on roll")

# Query WITH index
start = time.time()
collection.find_one({"roll": 49999})
end = time.time()
print("Time with index:", end - start)
