using Microsoft.Extensions.Logging;

using Yarp.Extensions.Firewall.Configuration;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

/// <summary>
/// Extensions for adding string evaluators
/// </summary>
public static class StringConditionBuilderContextExtensions
{
    extension(ConditionBuilderContext context)
    {
        /// <summary>
        /// Adds an evaluator for cookie values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestCookieStringEvaluator(StringMatchCondition matchCondition)
        {
            RequestCookieStringEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for cookie regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestCookieRegexEvaluator(StringMatchCondition matchCondition)
        {
            RequestCookieRegexEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for POST parameter values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestPostArgsStringEvaluator(StringMatchCondition matchCondition)
        {
            RequestPostArgsStringEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for POST parameter regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestPostArgsRegexEvaluator(StringMatchCondition matchCondition)
        {
            RequestPostArgsRegexEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for query parameter values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestQueryParamStringEvaluator(StringMatchCondition matchCondition)
        {
            RequestQueryParamStringEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for query parameter regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestQueryParamRegexEvaluator(StringMatchCondition matchCondition)
        {
            RequestQueryParamRegexEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body having any content.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodyStringAnyEvaluator(StringMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodyStringAnyEvaluator evaluator = new(
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodyStringAnyEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body equalling values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodyStringEqualsEvaluator(StringMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodyStringEqualsEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodyStringEqualsEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body containing values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodyStringContainsEvaluator(StringMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodyStringContainsEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodyStringContainsEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body starting with values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodyStringStartsWithEvaluator(StringMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodyStringStartsWithEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodyStringStartsWithEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body ending with values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodyStringEndsWithEvaluator(StringMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodyStringEndsWithEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodyStringEndsWithEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodyRegexEvaluator(StringMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodyRegexEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodyRegexEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request header values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestHeaderStringEvaluator(StringMatchCondition matchCondition)
        {
            RequestHeaderStringEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request header regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestHeaderRegexEvaluator(StringMatchCondition matchCondition)
        {
            RequestHeaderRegexEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request method values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestMethodStringEvaluator(StringMatchCondition matchCondition)
        {
            RequestMethodStringEvaluator evaluator = new(
                matchCondition.Operator,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request method regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestMethodRegexEvaluator(StringMatchCondition matchCondition)
        {
            RequestMethodRegexEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for URL path values.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestPathStringEvaluator(StringMatchCondition matchCondition)
        {
            RequestPathStringEvaluator evaluator = new(
                matchCondition.Operator,
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for URL path regular expression patterns.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestPathRegexEvaluator(StringMatchCondition matchCondition)
        {
            RequestPathRegexEvaluator evaluator = new(
                matchCondition.MatchValues,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }
    }
}
