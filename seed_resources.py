from mongo_database import resources_collection

# General guidance without confidential student data
resources = [
    {
        "category": "Academic",
        "title": "Academic Support",
        "description": "Contact your academic tutor for help with assignments, coursework and study skills."
    },
    {
        "category": "Financial",
        "title": "Financial Support",
        "description": "Contact the student finance team for guidance on financial difficulties and available support."
    },
    {
        "category": "Wellbeing",
        "title": "Wellbeing Support",
        "description": "Contact the university wellbeing team for emotional and mental health support."
    },
    {
        "category": "Disability",
        "title": "Disability Support",
        "description": "Contact disability services for accessibility support and reasonable adjustments."
    },
    {
        "category": "Accommodation",
        "title": "Accommodation Support",
        "description": "Contact the accommodation team for help with housing and maintenance issues."
    },
    {
        "category": "Other",
        "title": "General Student Support",
        "description": "Contact the student support team for other university-related concerns."
    }
]

# Prevent duplicate categories
resources_collection.create_index(
    "category",
    unique=True
)

# Insert or update resources without duplication
for resource in resources:
    resources_collection.update_one(
        {"category": resource["category"]},
        {"$set": resource},
        upsert=True
    )

print("Support resources created successfully")
print("Total resources:", resources_collection.count_documents({}))