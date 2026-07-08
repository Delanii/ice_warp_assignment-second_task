import os
import urllib3
import requests
import xml.etree.ElementTree as ET

from dotenv import load_dotenv

load_dotenv()

BASE_URL = "http://mail.example.com/icewarpapi"
USERNAME = os.environ["ICEWARP_USERNAME"]
PASSWORD = os.environ["ICEWARP_PASSWORD"]
DOMAIN = "http://www.example.com"

def disable_connection_security() -> None:

    urllib3.disable_warnings()
    print("WARNING: SSL certificate verification is disabled.")

def post_maintenance_api(xml: str) -> requests.Response:

    response = requests.post(
        BASE_URL,
        data = xml,
        headers = {"Content-Type": "text/xml"},
        verify = False,
    )

    if response.status_code != 200:

        raise RuntimeError(
            f"Unexpected HTTP status: {response.status_code}"
        )

    return response

def authenticate_maintenance_api() -> str:

    xml = f"""
    <iq uid="1" format="text/xml">
        <query xmlns="admin:iq:rpc">
            <commandname>authenticate</commandname>
            <commandparams>
                <email>{USERNAME}</email>
                <password>{PASSWORD}</password>
                <digest></digest>
                <authtype>0</authtype>
                <persistentlogin>0</persistentlogin>
            </commandparams>
        </query>
    </iq>
    """

    response = post_maintenance_api(xml)

    root = ET.fromstring(response.text)

    sid = root.find(".//sid")

    if sid is None:
        raise RuntimeError("Authentication failed.")

    return sid.text

def get_accounts(sid: str) -> list[str]:

    xml = f"""
    <iq sid="{sid}" type="get" format="application/xml">
        <query xmlns="admin:iq:rpc">
            <commandname>GetAccountsInfoList</commandname>
            <commandparams>
                <domainstr>{DOMAIN}</domainstr>
                <offset>0</offset>
                <count>100000</count>
                <filter>
                    <namemask>*</namemask>
                    <typemask>0</typemask>
                    <servicemask>0</servicemask>
                </filter>
            </commandparams>
        </query>
    </iq>
    """

    response = post_maintenance_api(xml)

    root = ET.fromstring(response.text)

    return [
        email.text
        for email in root.findall(".//email")
    ]

def verify_logged_user(accounts: list[str]) -> None:

    if USERNAME not in accounts:
        raise RuntimeError(
            f"Logged-in user '{USERNAME}' is missing from the account list."
        )
    
def logout(sid: str) -> None:

    xml = f"""
    <iq sid="{sid}" type="set" format="text/xml">
        <query xmlns="admin:iq:rpc">
            <commandname>logout</commandname>
        </query>
    </iq>
    """

    post_maintenance_api(xml)

def main() -> None:

    sid = authenticate_maintenance_api()

    try:
        accounts = get_accounts(sid)

        verify_logged_user(accounts)

        count = len(accounts)

    finally:
        logout(sid)

    print(count)

if __name__ == "__main__":
    main()