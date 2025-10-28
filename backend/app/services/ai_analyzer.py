"""
AI-powered security analysis service using LangChain
"""
import asyncio
import logging
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
from langchain_openai import ChatOpenAI
from langchain.schema import HumanMessage, SystemMessage
from langchain.prompts import ChatPromptTemplate
from langchain.chains import LLMChain
import os

logger = logging.getLogger(__name__)

class AIAnalyzer:
    """AI-powered security analyzer using LangChain and OpenAI"""
    
    def __init__(self):
        self.openai_api_key = os.getenv("OPENAI_API_KEY")
        if not self.openai_api_key:
            raise ValueError("OPENAI_API_KEY environment variable is required")
        
        # Initialize LangChain components
        self.llm = ChatOpenAI(
            model="gpt-4o-mini",
            temperature=0.1,
            max_tokens=2000,
            openai_api_key=self.openai_api_key
        )
        
        # Create analysis prompt template
        self.analysis_prompt = ChatPromptTemplate.from_messages([
            ("system", """You are an expert cybersecurity analyst specializing in phishing detection and URL analysis. 
            Analyze the provided URL and website content for security threats, particularly phishing attempts.
            
            Consider these factors:
            1. Domain reputation and age
            2. SSL certificate validity
            3. Suspicious patterns in URL structure
            4. Content analysis for phishing indicators
            5. Redirect chains and suspicious behavior
            6. Similarity to legitimate sites
            7. Social engineering tactics
            8. Technical security indicators
            
            Provide a detailed analysis with:
            - Overall risk assessment (0-100 scale)
            - Specific threat indicators found
            - Detailed explanations for each concern
            - Recommendations for users
            - Technical details about the analysis
            
            Be thorough but concise. Focus on actionable security insights."""),
            ("human", """URL: {url}
            
Website Content:
{content}

Additional Context:
{context}

Please provide a comprehensive security analysis of this URL and its content.""")
        ])
        
        # Create the analysis chain
        self.analysis_chain = LLMChain(
            llm=self.llm,
            prompt=self.analysis_prompt,
            verbose=True
        )
    
    async def analyze_url(self, url: str) -> Dict[str, Any]:
        """
        Perform comprehensive AI analysis of a URL
        """
        try:
            # Extract website content
            content = await self._extract_website_content(url)
            
            # Prepare context information
            context = self._prepare_context(url)
            
            # Run AI analysis
            analysis_result = await self._run_ai_analysis(url, content, context)
            
            # Parse and structure the result
            structured_result = self._parse_analysis_result(analysis_result)
            
            return structured_result
            
        except Exception as e:
            logger.error(f"Error in AI analysis: {str(e)}")
            return {
                "error": f"Analysis failed: {str(e)}",
                "risk_score": 50,
                "risk_level": "suspicious",
                "analysis": "Unable to complete analysis due to technical error"
            }
    
    async def _extract_website_content(self, url: str) -> str:
        """Extract and clean website content for analysis"""
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
            response.raise_for_status()
            
            soup = BeautifulSoup(response.content, 'html.parser')
            
            # Extract relevant content
            content_parts = []
            
            # Title
            title = soup.find('title')
            if title:
                content_parts.append(f"Title: {title.get_text().strip()}")
            
            # Meta description
            meta_desc = soup.find('meta', attrs={'name': 'description'})
            if meta_desc:
                content_parts.append(f"Description: {meta_desc.get('content', '').strip()}")
            
            # Headers
            headers = soup.find_all(['h1', 'h2', 'h3'])
            if headers:
                header_text = ' '.join([h.get_text().strip() for h in headers[:5]])
                content_parts.append(f"Headers: {header_text}")
            
            # Main content (first 2000 characters)
            main_content = soup.get_text()
            if main_content:
                cleaned_content = ' '.join(main_content.split())[:2000]
                content_parts.append(f"Content: {cleaned_content}")
            
            # Forms (potential phishing indicators)
            forms = soup.find_all('form')
            if forms:
                form_info = []
                for form in forms[:3]:  # Limit to first 3 forms
                    action = form.get('action', '')
                    method = form.get('method', 'GET')
                    form_info.append(f"Form: {method} -> {action}")
                content_parts.append(f"Forms: {'; '.join(form_info)}")
            
            # Links (potential redirects)
            links = soup.find_all('a', href=True)
            if links:
                link_urls = [link.get('href') for link in links[:10]]  # First 10 links
                content_parts.append(f"Links: {'; '.join(link_urls)}")
            
            return '\n\n'.join(content_parts)
            
        except Exception as e:
            logger.warning(f"Could not extract content from {url}: {str(e)}")
            return f"Content extraction failed: {str(e)}"
    
    def _prepare_context(self, url: str) -> str:
        """Prepare additional context for analysis"""
        try:
            parsed = urlparse(url)
            context_parts = []
            
            # Domain analysis
            domain = parsed.netloc
            context_parts.append(f"Domain: {domain}")
            
            # Path analysis
            path = parsed.path
            if path:
                context_parts.append(f"Path: {path}")
            
            # Query parameters
            query = parsed.query
            if query:
                context_parts.append(f"Query: {query}")
            
            # Protocol
            scheme = parsed.scheme
            context_parts.append(f"Protocol: {scheme}")
            
            # Check for suspicious patterns
            suspicious_patterns = []
            if any(char in domain for char in ['-', '_', '.']):
                suspicious_patterns.append("Multiple separators in domain")
            
            if len(domain.split('.')) > 3:
                suspicious_patterns.append("Complex subdomain structure")
            
            if any(keyword in domain.lower() for keyword in ['secure', 'login', 'account', 'verify', 'update']):
                suspicious_patterns.append("Suspicious keywords in domain")
            
            if suspicious_patterns:
                context_parts.append(f"Suspicious patterns: {'; '.join(suspicious_patterns)}")
            
            return '\n'.join(context_parts)
            
        except Exception as e:
            logger.warning(f"Could not prepare context for {url}: {str(e)}")
            return f"Context preparation failed: {str(e)}"
    
    async def _run_ai_analysis(self, url: str, content: str, context: str) -> str:
        """Run the AI analysis using LangChain"""
        try:
            # Run the analysis chain
            result = await self.analysis_chain.arun(
                url=url,
                content=content,
                context=context
            )
            return result
        except Exception as e:
            logger.error(f"AI analysis failed: {str(e)}")
            raise
    
    def _parse_analysis_result(self, analysis_text: str) -> Dict[str, Any]:
        """Parse the AI analysis result into structured format"""
        try:
            # Extract risk score (look for numbers 0-100)
            import re
            risk_score_match = re.search(r'risk[:\s]*(\d+)', analysis_text.lower())
            risk_score = int(risk_score_match.group(1)) if risk_score_match else 50
            
            # Determine risk level
            if risk_score < 30:
                risk_level = "safe"
            elif risk_score < 70:
                risk_level = "suspicious"
            else:
                risk_level = "phishing"
            
            # Extract key findings
            findings = []
            if "phishing" in analysis_text.lower():
                findings.append("Potential phishing indicators detected")
            if "suspicious" in analysis_text.lower():
                findings.append("Suspicious patterns identified")
            if "malware" in analysis_text.lower():
                findings.append("Possible malware indicators")
            if "redirect" in analysis_text.lower():
                findings.append("Suspicious redirects detected")
            
            # Extract recommendations
            recommendations = []
            if "https" not in analysis_text.lower():
                recommendations.append("Ensure the site uses HTTPS")
            if "certificate" in analysis_text.lower():
                recommendations.append("Verify SSL certificate validity")
            if "domain" in analysis_text.lower():
                recommendations.append("Check domain reputation")
            
            return {
                "risk_score": risk_score,
                "risk_level": risk_level,
                "analysis": analysis_text,
                "findings": findings,
                "recommendations": recommendations,
                "detailed_analysis": {
                    "content_analysis": "AI analyzed website content for phishing indicators",
                    "url_analysis": "AI examined URL structure and patterns",
                    "threat_assessment": f"Overall risk level: {risk_level} ({risk_score}/100)",
                    "ai_confidence": "High - GPT-4o-mini analysis"
                }
            }
            
        except Exception as e:
            logger.error(f"Error parsing analysis result: {str(e)}")
            return {
                "risk_score": 50,
                "risk_level": "suspicious",
                "analysis": analysis_text,
                "findings": ["Analysis completed but parsing failed"],
                "recommendations": ["Manual review recommended"],
                "detailed_analysis": {
                    "error": f"Parsing error: {str(e)}"
                }
            }

# Global instance
ai_analyzer = AIAnalyzer()
