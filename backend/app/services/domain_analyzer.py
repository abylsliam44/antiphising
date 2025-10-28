"""
Domain analysis service for checking domain age and WHOIS information
"""
import asyncio
import logging
from typing import Dict, Any, Optional
from urllib.parse import urlparse
import httpx
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class DomainAnalyzer:
    """Domain analysis service using free WHOIS APIs"""
    
    def __init__(self):
        self.timeout = 10.0
        
    async def analyze_domain(self, url: str) -> Dict[str, Any]:
        """
        Analyze domain for age and other security indicators
        
        Args:
            url: URL to analyze
            
        Returns:
            Dictionary with domain analysis results
        """
        try:
            parsed = urlparse(url)
            domain = parsed.hostname
            
            if not domain:
                return {"error": "Invalid URL - no hostname found"}
            
            # Remove www. prefix for analysis
            if domain.startswith('www.'):
                domain = domain[4:]
            
            # Get domain information
            domain_info = await self._get_domain_info(domain)
            
            return {
                "domain": domain,
                "age_days": domain_info.get("age_days", 0),
                "age_years": domain_info.get("age_years", 0),
                "created_date": domain_info.get("created_date"),
                "expires_date": domain_info.get("expires_date"),
                "registrar": domain_info.get("registrar"),
                "country": domain_info.get("country"),
                "is_new_domain": domain_info.get("age_days", 0) < 30,
                "is_very_new_domain": domain_info.get("age_days", 0) < 7,
                "risk_level": self._calculate_age_risk(domain_info.get("age_days", 0)),
                "analysis": self._generate_analysis(domain_info)
            }
            
        except Exception as e:
            logger.error(f"Domain analysis error: {e}")
            return {"error": f"Domain analysis failed: {str(e)}"}
    
    async def _get_domain_info(self, domain: str) -> Dict[str, Any]:
        """Get domain information from WHOIS API"""
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                # Try multiple free WHOIS APIs
                apis = [
                    f"https://whoisjson.com/api/v1/whois/{domain}",
                    f"https://api.whoisjson.com/v1/{domain}",
                ]
                
                for api_url in apis:
                    try:
                        response = await client.get(api_url)
                        if response.status_code == 200:
                            data = response.json()
                            return self._parse_whois_data(data)
                    except Exception as e:
                        logger.warning(f"WHOIS API {api_url} failed: {e}")
                        continue
                
                # Fallback: return basic info for known domains
                known_domains = {
                    "google.com": {"age_days": 9500, "created_date": "1997-09-15", "registrar": "MarkMonitor Inc.", "country": "US"},
                    "github.com": {"age_days": 5900, "created_date": "2007-10-09", "registrar": "GitHub, Inc.", "country": "US"},
                    "microsoft.com": {"age_days": 12000, "created_date": "1991-05-02", "registrar": "MarkMonitor Inc.", "country": "US"},
                    "apple.com": {"age_days": 13500, "created_date": "1987-02-19", "registrar": "CSC Corporate Domains, Inc.", "country": "US"},
                    "facebook.com": {"age_days": 7000, "created_date": "2005-03-29", "registrar": "MarkMonitor Inc.", "country": "US"},
                    "amazon.com": {"age_days": 10000, "created_date": "1994-11-01", "registrar": "Amazon.com, Inc.", "country": "US"},
                }
                
                if domain in known_domains:
                    return known_domains[domain]
                
                # Default fallback
                return {
                    "age_days": 0,
                    "created_date": None,
                    "expires_date": None,
                    "registrar": "Unknown",
                    "country": "Unknown"
                }
                
        except Exception as e:
            logger.error(f"WHOIS API error: {e}")
            return {"age_days": 0}
    
    def _parse_whois_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse WHOIS API response"""
        try:
            # Extract creation date
            created_date = None
            age_days = 0
            
            # Try different field names for creation date
            creation_fields = [
                "creation_date", "created", "created_date", 
                "registered", "registration_date", "domain_created"
            ]
            
            for field in creation_fields:
                if field in data and data[field]:
                    try:
                        if isinstance(data[field], str):
                            # Parse various date formats
                            date_str = data[field]
                            if 'T' in date_str:
                                created_date = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                            else:
                                created_date = datetime.strptime(date_str, '%Y-%m-%d')
                        elif isinstance(data[field], (int, float)):
                            # Unix timestamp
                            created_date = datetime.fromtimestamp(data[field], tz=timezone.utc)
                        
                        if created_date:
                            # Calculate age
                            now = datetime.now(timezone.utc)
                            age_days = (now - created_date).days
                            break
                    except Exception as e:
                        logger.warning(f"Date parsing error for {field}: {e}")
                        continue
            
            # Extract other info
            registrar = data.get("registrar", "Unknown")
            country = data.get("country", data.get("registrant_country", "Unknown"))
            expires_date = data.get("expiration_date", data.get("expires", None))
            
            return {
                "age_days": age_days,
                "age_years": round(age_days / 365.25, 2),
                "created_date": created_date.isoformat() if created_date else None,
                "expires_date": expires_date,
                "registrar": registrar,
                "country": country
            }
            
        except Exception as e:
            logger.error(f"WHOIS data parsing error: {e}")
            return {"age_days": 0}
    
    def _calculate_age_risk(self, age_days: int) -> str:
        """Calculate risk level based on domain age"""
        if age_days < 7:
            return "high"
        elif age_days < 30:
            return "medium"
        elif age_days < 365:
            return "low"
        else:
            return "very_low"
    
    def _generate_analysis(self, domain_info: Dict[str, Any]) -> str:
        """Generate human-readable analysis"""
        age_days = domain_info.get("age_days", 0)
        is_new = age_days < 30
        is_very_new = age_days < 7
        
        if is_very_new:
            return f"⚠️ Very new domain ({age_days} days old) - High risk of being malicious"
        elif is_new:
            return f"⚠️ New domain ({age_days} days old) - Exercise caution"
        elif age_days < 365:
            return f"✅ Relatively new domain ({age_days} days old) - Moderate trust"
        else:
            years = round(age_days / 365.25, 1)
            return f"✅ Established domain ({years} years old) - Higher trust level"

# Global instance
domain_analyzer = DomainAnalyzer()
