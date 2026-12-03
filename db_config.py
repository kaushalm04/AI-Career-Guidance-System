
import os
import mysql.connector
from dotenv import load_dotenv

load_dotenv()

def get_db_connection():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME", "career_guidance_db")
    )


if __name__ == "__main__":
    print("Starting database connection test...")

    try:
        connection = get_db_connection()

        if connection.is_connected():
            print("MySQL Database Connected Successfully!")

            cursor = connection.cursor()
            cursor.execute("SHOW TABLES")

            print("\nAvailable Tables:")

            for table in cursor.fetchall():
                print(table[0])

            cursor.close()
            connection.close()

    except mysql.connector.Error as error:
        print("MySQL Connection Error:", error)
